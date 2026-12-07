//! 稳态堆分配契约测试（独占进程 `#[global_allocator]`，验证关键热路径零/有界堆分配）。
//!
//! 模拟对端预先准备响应，并在测量期间使用栈缓冲收发。进程计数包含客户端及 Compio 驱动的分配。
//!
//! 运行命令：
//!
//! ```sh
//! cargo test --locked --release --all-features --test alloc_contracts -- --ignored --test-threads=1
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
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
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
    fail_next_alloc: AtomicBool,
}

#[cfg(feature = "service")]
struct FailAllocResetGuard<'a>(&'a CountingAlloc);

#[cfg(feature = "service")]
impl Drop for FailAllocResetGuard<'_> {
    fn drop(&mut self) {
        self.0.fail_next_alloc.store(false, Ordering::SeqCst);
    }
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
            fail_next_alloc: AtomicBool::new(false),
        }
    }

    #[cfg(feature = "service")]
    fn arm_fail_next_alloc(&self) -> FailAllocResetGuard<'_> {
        self.fail_next_alloc.store(true, Ordering::SeqCst);
        FailAllocResetGuard(self)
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
        if self.fail_next_alloc.load(Ordering::Relaxed)
            && self.fail_next_alloc.swap(false, Ordering::SeqCst)
        {
            return std::ptr::null_mut();
        }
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
        if self.fail_next_alloc.load(Ordering::Relaxed)
            && self.fail_next_alloc.swap(false, Ordering::SeqCst)
        {
            return std::ptr::null_mut();
        }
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
        if self.fail_next_alloc.load(Ordering::Relaxed)
            && self.fail_next_alloc.swap(false, Ordering::SeqCst)
        {
            return std::ptr::null_mut();
        }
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

/// 当前目标是否使用零每轮轮询事件缓冲分配的完成式内核驱动（64 位 Linux `io_uring` 与 Windows IOCP）。
const ZERO_POLL_EVENT_ALLOC_DRIVER: bool = cfg!(any(
    windows,
    all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "loongarch64",
            target_arch = "powerpc64",
        ),
    ),
));

/// 单次完成式套接字往返中 Compio 底层驱动自身的分配上界：
/// - 64 位 Linux `io_uring` 与 Windows IOCP 复用完成队列缓冲，单次往返不超过 4 次 `RawOp` 级分配；
/// - `polling`（macOS / BSD `kqueue` 或 32 位 Linux `epoll`）后端每次 `Proactor::poll` 额外构造一次临时 `polling::Events` 缓冲，单次往返不超过 6 次驱动分配。
const COMPIO_DRIVER_ALLOCS_PER_ROUNDTRIP: usize = if ZERO_POLL_EVENT_ALLOC_DRIVER { 4 } else { 6 };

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

            // 预构造稳态复用响应字节，稳态循环全程零堆分配。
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
        if ZERO_POLL_EVENT_ALLOC_DRIVER {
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

        // 对照组 3：验证借用式 BatchDispatcher::submit 同样严格零重分配、零边际堆分配。
        let _ = disp.submit(1).await.unwrap();
        let region_submit = Region::new(&GLOBAL);
        for round in 0..i32::try_from(ROUNDS).unwrap() {
            assert_eq!(disp.submit(round).await.unwrap(), round + 1);
        }
        let stats_submit = region_submit.change();
        assert_eq!(
            stats_submit.reallocations, 0,
            "BatchDispatcher::submit 稳态不得发生重分配，实际 {stats_submit:?}"
        );
        if ZERO_POLL_EVENT_ALLOC_DRIVER {
            assert_eq!(
                stats_submit.allocations, 0,
                "Linux io_uring 与 Windows IOCP 下 BatchDispatcher::submit 稳态必须严格零堆分配，实际 {stats_submit:?}"
            );
        } else {
            assert!(
                stats_submit.allocations <= ROUNDS,
                "polling 驱动下 BatchDispatcher::submit 每轮至多产生 1 次平台 Events 缓冲分配，实际 {stats_submit:?}"
            );
        }

        disp.close().unwrap();
        pool.close().await.unwrap();
        peer.join();
    });
}

#[test]
#[ignore = "独占进程级分配器统计，须使用 -- --ignored --test-threads=1 运行"]
fn prepared_transaction_single_roundtrip_zero_steady_reallocations() {
    run_local(async {
        const ROUNDS: usize = 32;
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            // 预备单往返事务：BEGIN + COMMIT + ROLLBACK（prepare_batch 逐成员独立 Sync）。
            for expected in *b"PDSPDSPDS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let mut prep_tx = Vec::new();
            for _ in 0..3 {
                prep_tx.extend_from_slice(&msg_parse_complete());
                prep_tx.extend_from_slice(&msg_param_desc(&[]));
                prep_tx.extend_from_slice(&support::msg_no_data());
                prep_tx.extend_from_slice(&msg_ready(b'I'));
            }
            sock.write_all(&prep_tx)?;

            // 预备业务 UPDATE 语句。
            for expected in *b"PDS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let mut prep_upd = Vec::new();
            prep_upd.extend_from_slice(&msg_parse_complete());
            prep_upd.extend_from_slice(&msg_param_desc(&[Oid::INT4, Oid::INT4]));
            prep_upd.extend_from_slice(&support::msg_no_data());
            prep_upd.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&prep_upd)?;

            let mut tx_reply = Vec::new();
            tx_reply.extend_from_slice(&msg_bind_complete());
            tx_reply.extend_from_slice(&msg_command_complete("BEGIN"));
            tx_reply.extend_from_slice(&msg_bind_complete());
            tx_reply.extend_from_slice(&msg_command_complete("UPDATE 1"));
            tx_reply.extend_from_slice(&msg_bind_complete());
            tx_reply.extend_from_slice(&msg_command_complete("COMMIT"));
            tx_reply.extend_from_slice(&msg_ready(b'I'));
            let mut scratch = [0_u8; 256];

            for _ in 0..(2 + ROUNDS) {
                for expected in *b"BEBEBES" {
                    assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, expected);
                }
                sock.write_all(&tx_reply)?;
            }
            assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, b'X');
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let tx = conn.prepare_transaction().await.unwrap();
        let upd = conn
            .prepare("UPDATE bench_kv SET v = $2 WHERE id = $1")
            .await
            .unwrap();

        // 预热。
        for i in 0..2_i32 {
            let comp = conn
                .execute_transaction(&tx, &upd, &[Parameter::from(i), Parameter::from(i + 1)])
                .await
                .unwrap();
            assert_eq!(comp.rows_affected, Some(1));
        }

        let region = Region::new(&GLOBAL);
        for i in 0..i32::try_from(ROUNDS).unwrap() {
            let comp = conn
                .execute_transaction(&tx, &upd, &[Parameter::from(i), Parameter::from(i + 10)])
                .await
                .unwrap();
            assert_eq!(comp.rows_affected, Some(1));
        }
        let stats = region.change();
        assert_eq!(
            stats.reallocations, 0,
            "单往返 execute_transaction 稳态不得发生缓冲重分配，实际 {stats:?}"
        );
        assert_eq!(
            stats.allocations, stats.deallocations,
            "单往返 execute_transaction 稳态不得残留未释放堆分配，实际 {stats:?}"
        );
        assert!(
            stats.allocations <= ROUNDS * COMPIO_DRIVER_ALLOCS_PER_ROUNDTRIP,
            "单往返 execute_transaction 每笔完整事务仅需单次驱动往返分配上界（<= {}），实际 {stats:?}",
            ROUNDS * COMPIO_DRIVER_ALLOCS_PER_ROUNDTRIP
        );

        conn.close().await.unwrap();
        peer.join();
    });
}

#[test]
#[ignore = "独占进程级分配器统计，须使用 -- --ignored --test-threads=1 运行"]
fn first_pipeline_window_inline_ring_and_two_param_statement_avoid_extra_heap_blocks() {
    use std::num::NonZeroUsize;

    use compio_postgres::{
        ExecutionScheduling, PipelineControl, PipelineOptions, PipelineSupply, SendPolicy,
    };

    run_local(async {
        let peer = MockPeer::start(|sock| {
            let mut prep_warm = Vec::new();
            prep_warm.extend_from_slice(&msg_parse_complete());
            prep_warm.extend_from_slice(&msg_param_desc(&[]));
            prep_warm.extend_from_slice(&support::msg_no_data());
            prep_warm.extend_from_slice(&msg_ready(b'I'));

            let mut close_warm = Vec::new();
            close_warm.extend_from_slice(&support::msg_close_complete());
            close_warm.extend_from_slice(&msg_ready(b'I'));

            let mut prep = Vec::new();
            prep.extend_from_slice(&msg_parse_complete());
            prep.extend_from_slice(&msg_param_desc(&[Oid::INT4, Oid::INT8]));
            prep.extend_from_slice(&support::msg_no_data());
            prep.extend_from_slice(&msg_ready(b'I'));

            let mut reply = Vec::new();
            for _ in 0..4 {
                reply.extend_from_slice(&msg_bind_complete());
                reply.extend_from_slice(&msg_command_complete("UPDATE 1"));
                reply.extend_from_slice(&msg_ready(b'I'));
            }
            let mut scratch = [0_u8; 256];

            complete_pg19_startup(sock)?;

            for expected in *b"PDS" {
                assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, expected);
            }
            sock.write_all(&prep_warm)?;
            for expected in *b"CS" {
                assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, expected);
            }
            sock.write_all(&close_warm)?;

            for expected in *b"PDS" {
                assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, expected);
            }
            sock.write_all(&prep)?;

            for _ in 0..4 {
                for expected in *b"BES" {
                    assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, expected);
                }
            }
            sock.write_all(&reply)?;
            assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, b'X');
            Ok(())
        });

        let mut cfg = peer.config();
        cfg.tcp = cfg.tcp.with_send_policy(SendPolicy::CoalesceBuffered);
        let mut conn = Connection::connect_tcp(cfg).await.unwrap();

        let warm = conn.prepare("SELECT 1").await.unwrap();
        conn.close_statement(&warm).await.unwrap();

        // 1. 验证 2 参数无列语句复用槽位 prepare 零新增常驻堆块（ParamOids::Inline 内联，无 Arc<[Oid]>）。
        let prep_region = Region::new(&GLOBAL);
        let stmt = conn
            .prepare("UPDATE bench_kv SET v = $2 WHERE id = $1")
            .await
            .unwrap();
        let prep_stats = prep_region.change();
        assert_eq!(stmt.param_oids(), &[Oid::INT4, Oid::INT8]);
        let clone_region = Region::new(&GLOBAL);
        let cloned = std::hint::black_box(stmt.clone());
        assert_eq!(clone_region.change().allocations, 0);
        drop(cloned);
        assert_eq!(
            prep_stats.allocations, prep_stats.deallocations,
            "2 参数无列 PreparedStatement 复用槽位不得新增任何常驻堆块，实际 {prep_stats:?}"
        );

        // 2. 新连接首次调用 max_inflight=4 (<= 64) 的 pipeline_window 复用内联 InflightRing::Inline([u16; 64])，
        // 绝不因首次进入流水线而动态分配 Box<[u16]> 在途环。
        let pipe_region = Region::new(&GLOBAL);
        let mut submitted = 0_i32;
        conn.pipeline_window(
            PipelineOptions::per_statement(
                NonZeroUsize::new(4).unwrap(),
                ExecutionScheduling::Uninterrupted,
            ),
            |stage| {
                if submitted >= 4 {
                    return Ok(PipelineSupply::Exhausted);
                }
                let id = submitted;
                submitted += 1;
                stage.push(
                    &stmt,
                    &[Parameter::from(id), Parameter::from(i64::from(id))],
                )
            },
            |_, _| Ok(PipelineControl::Continue),
            |_, _| Ok(PipelineControl::Continue),
        )
        .await
        .unwrap();
        let pipe_stats = pipe_region.change();
        assert_eq!(
            pipe_stats.allocations, pipe_stats.deallocations,
            "新连接首次 <= 64 深度 pipeline_window 结束后不得残留任何新建在途环堆块，实际 {pipe_stats:?}"
        );

        conn.close().await.unwrap();
        peer.join();
    });
}

#[test]
#[ignore = "独占进程级分配器统计，须使用 -- --ignored --test-threads=1 运行"]
fn database_error_clone_and_batch_ring_drain_zero_allocations() {
    let err_frame = support::msg_error(
        "ERROR",
        "23505",
        "duplicate key value violates unique constraint",
    );
    let parsed = match parse_frame(&err_frame, 4096).unwrap() {
        FrameParse::Complete { frame, .. } => frame,
        FrameParse::Incomplete => panic!("预期完整 ErrorResponse"),
    };
    let BackendMessage::ErrorResponse(wire_err) = parse_backend(parsed).unwrap() else {
        panic!("预期 ErrorResponse");
    };
    let construct_region = Region::new(&GLOBAL);
    let dbe = compio_postgres::DatabaseError::from(wire_err);
    let construct_stats = construct_region.change();
    assert_eq!(
        construct_stats.allocations, 1,
        "DatabaseError 构造必须合并为单次引用计数堆块分配，实际 {construct_stats:?}"
    );

    let clone_region = Region::new(&GLOBAL);
    for _ in 0..200 {
        let cloned = std::hint::black_box(dbe.clone());
        assert_eq!(cloned.code(), "23505");
    }
    let clone_stats = clone_region.change();
    assert_eq!(
        (clone_stats.allocations, clone_stats.reallocations),
        (0, 0),
        "DatabaseError::clone 必须严格零堆分配，实际 {clone_stats:?}"
    );
    drop(dbe);

    #[cfg(feature = "service")]
    run_local(async {
        use std::num::NonZeroUsize;

        use compio_postgres::{
            Error, PreparedStatement, TcpTransport,
            service::{
                BatchRing, BatchRingCompleter, BatchRingLimits, BatchRingOp, SqBatch, SqEntry,
            },
        };

        struct EchoBatchOp;
        impl BatchRingOp<TcpTransport, PreparedStatement> for EchoBatchOp {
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
            let mut scratch = [0_u8; 256];
            for expected_val in 0_i32..4 {
                for expected in *b"BES" {
                    assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, expected);
                }
                sock.write_all(
                    &[
                        msg_bind_complete(),
                        msg_data_row(&[Some(&expected_val.to_be_bytes())]),
                        msg_command_complete("SELECT 1"),
                        msg_ready(b'I'),
                    ]
                    .concat(),
                )?;
            }
            assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, b'X');
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let mut stmt = conn.prepare("SELECT $1::int4").await.unwrap();
        let mut ring: BatchRing<i32, i32, Error> = BatchRing::try_new(
            BatchRingLimits::new(
                NonZeroUsize::new(8).unwrap(),
                NonZeroUsize::new(8).unwrap(),
                NonZeroUsize::new(8).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        let mut init_batch = (0_u64..4).map(|k| SqEntry {
            user_data: k,
            request: i32::try_from(k).unwrap(),
        });
        assert_eq!(ring.push_batch(&mut init_batch), 4);
        assert_eq!(
            ring.drive_once(&mut conn, &mut stmt, &mut EchoBatchOp)
                .await
                .unwrap(),
            4
        );
        assert_eq!(ring.cq_len(), 4);

        let region = Region::new(&GLOBAL);
        {
            let mut drain = ring.drain();
            let first = drain.next().unwrap();
            assert_eq!((first.user_data, first.result.unwrap()), (0, 0));
            let last = drain.next_back().unwrap();
            assert_eq!((last.user_data, last.result.unwrap()), (3, 3));
            let second = drain.next().unwrap();
            assert_eq!((second.user_data, second.result.unwrap()), (1, 1));
            let third = drain.next_back().unwrap();
            assert_eq!((third.user_data, third.result.unwrap()), (2, 2));
            assert!(drain.next().is_none());
            assert!(drain.next_back().is_none());
        }
        let mut refill = (10_u64..14).map(|k| SqEntry {
            user_data: k,
            request: i32::try_from(k).unwrap(),
        });
        assert_eq!(ring.push_batch(&mut refill), 4);
        let stats = region.change();
        assert_eq!(
            (stats.allocations, stats.reallocations),
            (0, 0),
            "非空 CqDrain 正向/逆向遍历与 BatchRing::push_batch 必须严格零堆分配，实际 {stats:?}"
        );
        assert!(ring.cq_is_empty());
        assert_eq!(ring.sq_len(), 4);

        conn.close().await.unwrap();
        peer.join();
    });
}

#[test]
#[ignore = "独占进程级分配器统计，须使用 -- --ignored --test-threads=1 运行"]
fn prepared_tx_pipeline_collect_into_and_prepared_copy_buffer_reuse_zero_reallocations() {
    use compio_postgres::{
        CopyDataBuffer, CopyInLimits, CopyOutLimits, OwnedBatch, PipelineRequest, QueryCompletion,
    };

    run_local(async {
        const ROUNDS: usize = 16;
        let peer = MockPeer::start(|sock| {
            let mut prep_tx = Vec::new();
            for _ in 0..3 {
                prep_tx.extend_from_slice(&msg_parse_complete());
                prep_tx.extend_from_slice(&msg_param_desc(&[]));
                prep_tx.extend_from_slice(&support::msg_no_data());
                prep_tx.extend_from_slice(&msg_ready(b'I'));
            }
            let mut prep_sel = Vec::new();
            prep_sel.extend_from_slice(&msg_parse_complete());
            prep_sel.extend_from_slice(&msg_param_desc(&[Oid::INT4]));
            prep_sel.extend_from_slice(&msg_row_desc(&[("v", Oid::INT4, Format::Binary)]));
            prep_sel.extend_from_slice(&msg_ready(b'I'));

            let mut prep_copy = Vec::new();
            for _ in 0..2 {
                prep_copy.extend_from_slice(&msg_parse_complete());
                prep_copy.extend_from_slice(&msg_param_desc(&[]));
                prep_copy.extend_from_slice(&support::msg_no_data());
                prep_copy.extend_from_slice(&msg_ready(b'I'));
            }

            let mut tx_reply = Vec::new();
            tx_reply.extend_from_slice(&msg_bind_complete());
            tx_reply.extend_from_slice(&msg_command_complete("BEGIN"));
            for v in [10_i32, 20] {
                tx_reply.extend_from_slice(&msg_bind_complete());
                tx_reply.extend_from_slice(&msg_data_row(&[Some(&v.to_be_bytes())]));
                tx_reply.extend_from_slice(&msg_command_complete("SELECT 1"));
            }
            tx_reply.extend_from_slice(&msg_bind_complete());
            tx_reply.extend_from_slice(&msg_command_complete("COMMIT"));
            tx_reply.extend_from_slice(&msg_ready(b'I'));

            let copy_in_start =
                [msg_bind_complete(), support::msg_copy_in_response(0, &[0])].concat();
            let copy_in_done = [msg_command_complete("COPY 2"), msg_ready(b'I')].concat();
            let copy_out_reply = [
                msg_bind_complete(),
                support::msg_copy_out_response(0, &[0]),
                support::msg_copy_data(b"row_a\n"),
                support::msg_copy_data(b"row_b\n"),
                support::msg_copy_done(),
                msg_command_complete("COPY 2"),
                msg_ready(b'I'),
            ]
            .concat();
            let mut scratch = [0_u8; 256];

            complete_pg19_startup(sock)?;
            for expected in *b"PDSPDSPDS" {
                assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, expected);
            }
            sock.write_all(&prep_tx)?;
            for expected in *b"PDS" {
                assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, expected);
            }
            sock.write_all(&prep_sel)?;
            for expected in *b"PDSPDS" {
                assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, expected);
            }
            sock.write_all(&prep_copy)?;

            for _ in 0..(2 + ROUNDS) {
                for expected in *b"BEBEBEBES" {
                    assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, expected);
                }
                sock.write_all(&tx_reply)?;
            }

            for _ in 0..(2 + ROUNDS) {
                for expected in *b"BES" {
                    assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, expected);
                }
                sock.write_all(&copy_in_start)?;
                assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, b'd');
                assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, b'd');
                assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, b'c');
                assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, b'S');
                sock.write_all(&copy_in_done)?;

                for expected in *b"BES" {
                    assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, expected);
                }
                sock.write_all(&copy_out_reply)?;
            }

            assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, b'X');
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let tx = conn.prepare_transaction().await.unwrap();
        let sel = conn.prepare("SELECT $1::int4").await.unwrap();
        let copy_stmts = conn
            .prepare_batch(&[
                compio_postgres::PrepareSpec::new("COPY t FROM STDIN")
                    .with_result_formats(compio_postgres::ResultFormats::TEXT),
                compio_postgres::PrepareSpec::new("COPY t TO STDOUT")
                    .with_result_formats(compio_postgres::ResultFormats::TEXT),
            ])
            .await
            .unwrap();
        let stmt_in = copy_stmts.first().unwrap();
        let stmt_out = copy_stmts.get(1).unwrap();

        let p1 = [Parameter::from(1_i32)];
        let p2 = [Parameter::from(2_i32)];
        let reqs = [
            PipelineRequest::new(&sel, &p1),
            PipelineRequest::new(&sel, &p2),
        ];
        let mut pipe_out: Vec<(OwnedBatch, QueryCompletion)> = Vec::with_capacity(2);
        for _ in 0..2 {
            conn.pipeline_transaction_collect_into(&tx, &reqs, 512, &mut pipe_out)
                .await
                .unwrap();
        }

        let tx_region = Region::new(&GLOBAL);
        for _ in 0..ROUNDS {
            conn.pipeline_transaction_collect_into(&tx, &reqs, 512, &mut pipe_out)
                .await
                .unwrap();
            assert_eq!(pipe_out.len(), 2);
        }
        let tx_stats = tx_region.change();
        assert_eq!(
            tx_stats.reallocations, 0,
            "pipeline_transaction_collect_into 复用 OwnedBatch 稳态不得发生重分配，实际 {tx_stats:?}"
        );
        assert_eq!(
            tx_stats.allocations, tx_stats.deallocations,
            "pipeline_transaction_collect_into 稳态不得残留未释放堆块，实际 {tx_stats:?}"
        );
        assert!(
            tx_stats.allocations <= ROUNDS * COMPIO_DRIVER_ALLOCS_PER_ROUNDTRIP,
            "pipeline_transaction_collect_into 稳态不得每轮重新分配内层 OwnedBatch，实际 {tx_stats:?}"
        );

        let mut copy_buf = CopyDataBuffer::with_capacity(128, 4096).unwrap();
        let mut out_bytes = Vec::with_capacity(128);
        for _ in 0..2 {
            let mut cin = conn
                .copy_in_prepared(stmt_in, CopyInLimits::standard())
                .await
                .unwrap();
            copy_buf.clear();
            copy_buf.extend_from_slice(b"r1\n").unwrap();
            cin.send_buffer(&mut copy_buf).await.unwrap();
            cin.send_and_finish(b"r2\n").await.unwrap();

            let cout = conn
                .copy_out_prepared(stmt_out, CopyOutLimits::standard())
                .await
                .unwrap();
            cout.collect_into(&mut out_bytes).await.unwrap();
        }

        let copy_region = Region::new(&GLOBAL);
        for _ in 0..ROUNDS {
            let mut cin = conn
                .copy_in_prepared(stmt_in, CopyInLimits::standard())
                .await
                .unwrap();
            copy_buf.clear();
            copy_buf.extend_from_slice(b"r1\n").unwrap();
            assert_eq!(cin.send_buffer(&mut copy_buf).await.unwrap(), 3);
            assert_eq!(cin.send_and_finish(b"r2\n").await.unwrap().rows, 2);

            let cout = conn
                .copy_out_prepared(stmt_out, CopyOutLimits::standard())
                .await
                .unwrap();
            assert_eq!(cout.collect_into(&mut out_bytes).await.unwrap().rows, 2);
            assert_eq!(out_bytes, b"row_a\nrow_b\n");
        }
        let copy_stats = copy_region.change();
        assert_eq!(
            copy_stats.reallocations, 0,
            "copy_in_prepared(send_buffer + send_and_finish) 与 copy_out_prepared(collect_into) 稳态不得发生缓冲重分配，实际 {copy_stats:?}"
        );
        assert_eq!(
            copy_stats.allocations, copy_stats.deallocations,
            "预备 COPY 稳态不得残留未释放堆块，实际 {copy_stats:?}"
        );

        conn.close().await.unwrap();
        peer.join();
    });
}

/// 验证同步非排空错误分支（`OnError::RecoverExplicitly`）不产生任何 `Box::pin` 堆分配，
/// 且 `CopyIn` 上传期间混入 `NoticeResponse` 在稳态下同样保持零重分配。
#[test]
#[ignore = "独占进程级分配器统计，须使用 -- --ignored --test-threads=1 运行"]
fn explicit_error_halt_zero_box_pin_and_copy_in_notice_zero_reallocations() {
    use compio_postgres::{
        CopyInLimits, Error, ExecutionScheduling, OnError, QueryLimits, QueryOptions, ReuseState,
    };

    run_local(async {
        const ROUNDS: usize = 16;

        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            // 预备 SELECT 与 COPY IN 语句 + 预备事务三元组（BEGIN/COMMIT/ROLLBACK）。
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
            for expected in *b"PDS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let no_data_ready = [
                msg_parse_complete(),
                msg_param_desc(&[]),
                support::backend_frame(b'n', b""),
                msg_ready(b'I'),
            ]
            .concat();
            sock.write_all(&no_data_ready)?;

            for _ in 0..3 {
                for expected in *b"PDS" {
                    assert_eq!(read_frontend_msg(sock)?.0, expected);
                }
            }
            sock.write_all(
                &[no_data_ready.clone(), no_data_ready.clone(), no_data_ready].concat(),
            )?;

            // 在测量循环前一次性组装全部固定回包，确保对端模拟线程测量期间 0 堆分配。
            let query_reply = [
                msg_bind_complete(),
                msg_data_row(&[Some(&1_i32.to_be_bytes())]),
                msg_command_complete("SELECT 1"),
                msg_ready(b'I'),
            ]
            .concat();
            let tx_err_reply = [
                msg_bind_complete(),
                msg_command_complete("BEGIN"),
                msg_bind_complete(),
                support::msg_error("ERROR", "23505", "dup"),
                msg_ready(b'E'),
            ]
            .concat();
            let rollback_reply = [
                msg_bind_complete(),
                msg_command_complete("ROLLBACK"),
                msg_ready(b'I'),
            ]
            .concat();
            let copy_start_reply =
                [msg_bind_complete(), support::msg_copy_in_response(0, &[0])].concat();
            let copy_done_with_notice_reply = [
                support::backend_frame(b'N', b"SNOTICE\0VNOTICE\0C00000\0Mnote\0\0"),
                msg_command_complete("COPY 1"),
                msg_ready(b'I'),
            ]
            .concat();
            let mut scratch = [0_u8; 256];

            for _ in 0..(2 + ROUNDS) {
                // 1) query_for_each_with（OnError::RecoverExplicitly）显式排空恢复路径
                for expected in *b"BES" {
                    assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, expected);
                }
                sock.write_all(&query_reply)?;

                // 2) execute_transaction_with(RecoverExplicitly) 遭遇 23505，随后 rollback_transaction 恢复
                for expected in *b"BEBEBES" {
                    assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, expected);
                }
                sock.write_all(&tx_err_reply)?;
                for expected in *b"BES" {
                    assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, expected);
                }
                sock.write_all(&rollback_reply)?;

                // 3) copy_in_prepared 期间混入 NoticeResponse
                for expected in *b"BES" {
                    assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, expected);
                }
                sock.write_all(&copy_start_reply)?;
                for expected in *b"dcS" {
                    assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, expected);
                }
                sock.write_all(&copy_done_with_notice_reply)?;
            }

            assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, b'X');
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let stmt_sel = conn.prepare("SELECT 1::int4").await.unwrap();
        let stmt_copy = conn.prepare("COPY t FROM STDIN").await.unwrap();
        let ptx = conn.prepare_transaction().await.unwrap();
        let explicit_opts = QueryOptions::new(
            QueryLimits::short_queries(),
            ExecutionScheduling::Uninterrupted,
            OnError::RecoverExplicitly,
        );

        let step = async |conn: &mut Connection<_>| {
            let err = conn
                .query_for_each_with(&stmt_sel, &[], explicit_opts, |_| {
                    Err(Error::InvalidInput("visitor halt"))
                })
                .await
                .unwrap_err();
            assert!(matches!(err, Error::InvalidInput("visitor halt")));
            assert_eq!(conn.reuse_state(), ReuseState::Recoverable);
            // 同包已缓冲 CommandComplete + ReadyForQuery('I')，recover_to_ready 纯内存排空，零 I/O、零分配。
            let drain_reg = Region::new(&GLOBAL);
            conn.recover_to_ready_with(explicit_opts).await.unwrap();
            assert_eq!(
                drain_reg.change().allocations,
                0,
                "已缓冲 ReadyForQuery 的 recover_to_ready_with 必须严格 0 分配"
            );

            let tx_err = conn
                .execute_transaction_with(&ptx, &stmt_sel, &[], explicit_opts)
                .await
                .unwrap_err();
            assert_eq!(tx_err.sqlstate(), Some("23505"));
            assert_eq!(conn.reuse_state(), ReuseState::Recoverable);
            conn.rollback_transaction(&ptx).await.unwrap();
            assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

            let cin = conn
                .copy_in_prepared(&stmt_copy, CopyInLimits::standard())
                .await
                .unwrap();
            assert_eq!(cin.send_and_finish(b"1\n").await.unwrap().rows, 1);
        };

        for _ in 0..2 {
            step(&mut conn).await;
        }

        let region = Region::new(&GLOBAL);
        for _ in 0..ROUNDS {
            step(&mut conn).await;
        }
        let stats = region.change();
        assert_eq!(
            stats.reallocations, 0,
            "RecoverExplicitly 同步错误路径与带 Notice 的 CopyIn 稳态不得发生重分配，实际 {stats:?}"
        );
        assert_eq!(
            stats.allocations, stats.deallocations,
            "稳态不得残留未释放堆块，实际 {stats:?}"
        );
        // 每轮包含 5 次网络往返（Compio 驱动分配）与 1 次服务端 ErrorResponse 构造的 DatabaseError(Arc)，严禁出现任何额外 Box::pin 堆分配。
        assert!(
            stats.allocations <= ROUNDS * (5 * COMPIO_DRIVER_ALLOCS_PER_ROUNDTRIP + 1),
            "同步非排空错误分支不得产生额外 Box::pin 堆分配，实际 {stats:?}"
        );

        conn.close().await.unwrap();
        peer.join();
    });
}

#[cfg(feature = "service")]
#[test]
#[ignore = "独占进程级分配器统计，须使用 -- --ignored --test-threads=1 运行"]
fn batch_ring_drain_completions_retains_cq_entries_on_oom() {
    use std::num::NonZeroUsize;

    use compio_postgres::{
        Error, PreparedStatement, TcpTransport,
        service::{BatchRing, BatchRingCompleter, BatchRingLimits, BatchRingOp, CqEntry, SqBatch},
    };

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

            let mut scratch = [0_u8; 256];
            for expected_val in [7_i32, 8] {
                for expected in *b"BES" {
                    assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, expected);
                }
                sock.write_all(
                    &[
                        msg_bind_complete(),
                        msg_data_row(&[Some(&expected_val.to_be_bytes())]),
                        msg_command_complete("SELECT 1"),
                        msg_ready(b'I'),
                    ]
                    .concat(),
                )?;
            }
            assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, b'X');
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let mut stmt = conn.prepare("SELECT $1::int4").await.unwrap();
        let mut ring: BatchRing<i32, i32, Error> = BatchRing::try_new(
            BatchRingLimits::new(
                NonZeroUsize::new(4).unwrap(),
                NonZeroUsize::new(4).unwrap(),
                NonZeroUsize::new(4).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        ring.try_push(1, 7).unwrap();
        ring.try_push(2, 8).unwrap();
        assert_eq!(
            ring.drive_once(&mut conn, &mut stmt, &mut TwoItemOp)
                .await
                .unwrap(),
            2
        );
        assert_eq!(ring.cq_len(), 2);

        let mut out: Vec<CqEntry<i32, Error>> = Vec::new();
        let reset_guard = GLOBAL.arm_fail_next_alloc();
        let oom_res = ring.drain_completions(&mut out);
        drop(reset_guard);

        assert!(matches!(oom_res, Err(Error::Allocation(_))));
        assert_eq!(ring.cq_len(), 2, "预留失败后 CQ 条目须完整保留");
        assert!(out.is_empty());

        assert_eq!(ring.drain_completions(&mut out).unwrap(), 2);
        assert_eq!(out.len(), 2);
        let first = out.first().unwrap();
        let second = out.get(1).unwrap();
        assert_eq!(first.user_data, 1);
        assert_eq!(*first.result.as_ref().unwrap(), 7);
        assert_eq!(second.user_data, 2);
        assert_eq!(*second.result.as_ref().unwrap(), 8);
        assert!(ring.cq_is_empty());

        conn.close().await.unwrap();
        peer.join();
    });
}

/// 验证 `Executor::pipeline_collect_into` 与 `Connection::query_transaction_collect_into` 原地复用输出缓冲时的稳态零堆分配契约。
#[test]
#[ignore = "独占进程级分配器统计，须使用 -- --ignored --test-threads=1 运行"]
fn executor_pipeline_collect_into_and_query_tx_collect_into_steady_state_zero_allocations() {
    use std::num::NonZeroUsize;

    use compio_postgres::{
        ExecutionScheduling, PipelineItemOutcome, PipelineOptions, PipelineRequest,
        PreparedStatement,
    };

    async fn collect_via_executor(
        db: &mut impl Executor,
        stmt: &PreparedStatement,
        p1: &[Parameter<'_>],
        p2: &[Parameter<'_>],
        opts: PipelineOptions,
        out: &mut Vec<PipelineItemOutcome>,
    ) {
        let reqs = [
            PipelineRequest::new(stmt, p1),
            PipelineRequest::new(stmt, p2),
        ];
        db.pipeline_collect_into(&reqs, opts, 512, out)
            .await
            .unwrap();
    }

    run_local(async {
        const ROUNDS: usize = 16;
        let peer = MockPeer::start(|sock| {
            let mut prep_tx = Vec::new();
            for _ in 0..3 {
                prep_tx.extend_from_slice(&msg_parse_complete());
                prep_tx.extend_from_slice(&msg_param_desc(&[]));
                prep_tx.extend_from_slice(&support::msg_no_data());
                prep_tx.extend_from_slice(&msg_ready(b'I'));
            }
            let prep_sel = [
                msg_parse_complete(),
                msg_param_desc(&[Oid::INT4]),
                msg_row_desc(&[("v", Oid::INT4, Format::Binary)]),
                msg_ready(b'I'),
            ]
            .concat();

            let mut pipe_reply = Vec::new();
            for v in [10_i32, 20] {
                pipe_reply.extend_from_slice(&msg_bind_complete());
                pipe_reply.extend_from_slice(&msg_data_row(&[Some(&v.to_be_bytes())]));
                pipe_reply.extend_from_slice(&msg_command_complete("SELECT 1"));
                pipe_reply.extend_from_slice(&msg_ready(b'I'));
            }
            let qtx_reply = [
                msg_bind_complete(),
                msg_command_complete("BEGIN"),
                msg_bind_complete(),
                msg_data_row(&[Some(&77_i32.to_be_bytes())]),
                msg_command_complete("SELECT 1"),
                msg_bind_complete(),
                msg_command_complete("COMMIT"),
                msg_ready(b'I'),
            ]
            .concat();
            let mut scratch = [0_u8; 256];

            complete_pg19_startup(sock)?;
            for expected in *b"PDSPDSPDS" {
                assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, expected);
            }
            sock.write_all(&prep_tx)?;
            for expected in *b"PDS" {
                assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, expected);
            }
            sock.write_all(&prep_sel)?;

            for _ in 0..(2 + ROUNDS) {
                for expected in *b"BESBES" {
                    assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, expected);
                }
                sock.write_all(&pipe_reply)?;
            }

            for _ in 0..(2 + ROUNDS) {
                for expected in *b"BEBEBES" {
                    assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, expected);
                }
                sock.write_all(&qtx_reply)?;
            }

            assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, b'X');
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let tx = conn.prepare_transaction().await.unwrap();
        let sel = conn.prepare("SELECT $1::int4").await.unwrap();
        let p1 = [Parameter::from(10_i32)];
        let p2 = [Parameter::from(20_i32)];
        let pipe_opts = PipelineOptions::per_statement(
            NonZeroUsize::new(4).unwrap(),
            ExecutionScheduling::Uninterrupted,
        );

        let mut pipe_out: Vec<PipelineItemOutcome> = Vec::with_capacity(2);
        for _ in 0..2 {
            collect_via_executor(&mut conn, &sel, &p1, &p2, pipe_opts, &mut pipe_out).await;
        }

        let pipe_region = Region::new(&GLOBAL);
        for _ in 0..ROUNDS {
            collect_via_executor(&mut conn, &sel, &p1, &p2, pipe_opts, &mut pipe_out).await;
            assert_eq!(pipe_out.len(), 2);
            match (pipe_out.first(), pipe_out.get(1)) {
                (
                    Some(PipelineItemOutcome::Success { rows: r0, .. }),
                    Some(PipelineItemOutcome::Success { rows: r1, .. }),
                ) => {
                    assert_eq!(r0.rows().next().unwrap().get::<i32>(0).unwrap(), 10);
                    assert_eq!(r1.rows().next().unwrap().get::<i32>(0).unwrap(), 20);
                }
                other => panic!("预期两条 Success 结果，实际 {other:?}"),
            }
        }
        let pipe_stats = pipe_region.change();
        assert_eq!(
            pipe_stats.reallocations, 0,
            "Executor::pipeline_collect_into 复用 OwnedBatch 稳态不得发生重分配，实际 {pipe_stats:?}"
        );
        assert_eq!(
            pipe_stats.allocations, pipe_stats.deallocations,
            "Executor::pipeline_collect_into 稳态不得残留未释放堆块，实际 {pipe_stats:?}"
        );
        assert!(
            pipe_stats.allocations <= ROUNDS * COMPIO_DRIVER_ALLOCS_PER_ROUNDTRIP,
            "Executor::pipeline_collect_into 客户端自身必须稳态零堆分配，实际 {pipe_stats:?}"
        );

        let mut qtx_batch = OwnedBatch::new(512, AllocationPolicy::Grow);
        for _ in 0..2 {
            conn.query_transaction_collect_into(&tx, &sel, &p1, &mut qtx_batch)
                .await
                .unwrap();
        }

        let qtx_region = Region::new(&GLOBAL);
        for _ in 0..ROUNDS {
            let done = conn
                .query_transaction_collect_into(&tx, &sel, &p1, &mut qtx_batch)
                .await
                .unwrap();
            assert_eq!(done.rows_returned, 1);
            assert_eq!(qtx_batch.rows().next().unwrap().get::<i32>(0).unwrap(), 77);
        }
        let qtx_stats = qtx_region.change();
        assert_eq!(
            qtx_stats.reallocations, 0,
            "query_transaction_collect_into 复用 OwnedBatch 稳态不得发生重分配，实际 {qtx_stats:?}"
        );
        assert_eq!(
            qtx_stats.allocations, qtx_stats.deallocations,
            "query_transaction_collect_into 稳态不得残留未释放堆块，实际 {qtx_stats:?}"
        );
        assert!(
            qtx_stats.allocations <= ROUNDS * COMPIO_DRIVER_ALLOCS_PER_ROUNDTRIP,
            "query_transaction_collect_into 客户端自身必须稳态零堆分配，实际 {qtx_stats:?}"
        );

        conn.close().await.unwrap();
        peer.join();
    });
}

/// 验证 25 字节内联 `EncodedValue` SBO（`Numeric`/`Range`/`BitString`）与流式 `&Json<T>` / `&Jsonb<T>` 直写 `Bind` 严格零堆分配。
#[test]
#[ignore = "独占进程级分配器统计，须使用 -- --ignored --test-threads=1 运行"]
fn encoded_value_sbo_and_streaming_json_bind_zero_allocations() {
    use std::ops::Bound;

    #[cfg(feature = "serde_json")]
    use compio_postgres::types::{Json, Jsonb};
    use compio_postgres::{
        ResultFormats,
        protocol::encode_bind,
        types::{BitString, RangeLayout, RangeValue, encode_numeric_str, encode_range},
    };

    let mut wire = Vec::with_capacity(1024);
    let bits = BitString::new(24, &[0xAB, 0xCD, 0xEF]).unwrap();
    let res_fmts = ResultFormats::All(Format::Binary);
    #[cfg(feature = "serde_json")]
    let sample = (
        9_876_543_210_i64,
        "order.created",
        ["vip", "fast", "sbo"],
        true,
    );

    // 预热输出缓冲。
    wire.clear();
    let num0 = encode_numeric_str("1234567890123456.78901234", 64).unwrap();
    let rng0 = encode_range(
        RangeLayout::INT8RANGE,
        &RangeValue::Bounded {
            lower: Bound::Included(Parameter::from(1_i64)),
            upper: Bound::Excluded(Parameter::from(1000_i64)),
        },
        64,
    )
    .unwrap();
    let bit0 = bits.to_encoded(Oid::VARBIT, 64).unwrap();
    encode_bind(
        &mut wire,
        "",
        "s0",
        &[num0.parameter(), rng0.parameter(), bit0.parameter()],
        &res_fmts,
        1024,
    )
    .unwrap();

    let region = Region::new(&GLOBAL);
    for i in 0..100_i64 {
        wire.clear();
        let num = encode_numeric_str("1234567890123456.78901234", 64).unwrap();
        let rng = encode_range(
            RangeLayout::INT8RANGE,
            &RangeValue::Bounded {
                lower: Bound::Included(Parameter::from(i)),
                upper: Bound::Excluded(Parameter::from(i + 1000)),
            },
            64,
        )
        .unwrap();
        let bit = bits.to_encoded(Oid::VARBIT, 64).unwrap();
        #[cfg(feature = "serde_json")]
        let j1 = Json(&sample);
        #[cfg(feature = "serde_json")]
        let j2 = Jsonb(&sample);
        #[cfg(feature = "serde_json")]
        let params = [
            num.parameter(),
            rng.parameter(),
            bit.parameter(),
            Parameter::from(&j1),
            Parameter::from(&j2),
            Parameter::from("tier2-text-param"),
            Parameter::null(Oid::TEXT),
        ];
        #[cfg(not(feature = "serde_json"))]
        let params = [
            num.parameter(),
            rng.parameter(),
            bit.parameter(),
            Parameter::from("tier2-text-param"),
            Parameter::null(Oid::TEXT),
        ];
        encode_bind(&mut wire, "", "s0", &params, &res_fmts, 1024).unwrap();
        assert!(wire.len() > 40);
    }
    let stats = region.change();
    assert_eq!(
        (stats.allocations, stats.reallocations),
        (0, 0),
        "25B SBO EncodedValue 与流式 Json/Jsonb 参数直写 Bind 必须严格零堆分配，实际 {stats:?}"
    );
}

/// 验证二级预烘焙 `Bind` 模板（变长/NULL/流式 JSON/5 参数）与多语句单往返事务融合路径稳态零客户端堆分配。
#[cfg(feature = "serde_json")]
#[test]
#[ignore = "独占进程级分配器统计，须使用 -- --ignored --test-threads=1 运行"]
fn tier2_baked_bind_and_multi_stmt_tx_pipeline_steady_state_zero_allocations() {
    use compio_postgres::{
        OwnedBatch, PipelineRequest, QueryCompletion,
        types::{Jsonb, encode_numeric_str},
    };

    run_local(async {
        const ROUNDS: usize = 16;
        let peer = MockPeer::start(|sock| {
            let mut prep_tx = Vec::new();
            for _ in 0..3 {
                prep_tx.extend_from_slice(&msg_parse_complete());
                prep_tx.extend_from_slice(&msg_param_desc(&[]));
                prep_tx.extend_from_slice(&support::msg_no_data());
                prep_tx.extend_from_slice(&msg_ready(b'I'));
            }
            let prep_5p = [
                msg_parse_complete(),
                msg_param_desc(&[Oid::INT8, Oid::TEXT, Oid::JSONB, Oid::TEXT, Oid::NUMERIC]),
                support::msg_no_data(),
                msg_ready(b'I'),
            ]
            .concat();

            let multi_tx_reply = [
                msg_bind_complete(),
                msg_command_complete("BEGIN"),
                msg_bind_complete(),
                msg_command_complete("UPDATE 1"),
                msg_bind_complete(),
                msg_command_complete("UPDATE 1"),
                msg_bind_complete(),
                msg_command_complete("COMMIT"),
                msg_ready(b'I'),
            ]
            .concat();

            let mut scratch = [0_u8; 256];
            complete_pg19_startup(sock)?;
            for expected in *b"PDSPDSPDS" {
                assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, expected);
            }
            sock.write_all(&prep_tx)?;
            for expected in *b"PDS" {
                assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, expected);
            }
            sock.write_all(&prep_5p)?;

            for _ in 0..(2 + ROUNDS) {
                for expected in *b"BEBEBEBES" {
                    assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, expected);
                }
                sock.write_all(&multi_tx_reply)?;
            }

            assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, b'X');
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let tx = conn.prepare_transaction().await.unwrap();
        let upd = conn
            .prepare("UPDATE t SET b = $2, meta = $3, note = $4, amt = $5 WHERE id = $1")
            .await
            .unwrap();
        let mut out: Vec<(OwnedBatch, QueryCompletion)> = Vec::with_capacity(2);

        for warm in 0..2_i32 {
            let meta = Jsonb(("bench", warm));
            let amt = encode_numeric_str("99.95", 64).unwrap();
            let p1 = [
                Parameter::from(1_i64),
                Parameter::from("debit"),
                Parameter::from(&meta),
                Parameter::null(Oid::TEXT),
                amt.parameter(),
            ];
            let p2 = [
                Parameter::from(2_i64),
                Parameter::from("credit"),
                Parameter::from(&meta),
                Parameter::null(Oid::TEXT),
                amt.parameter(),
            ];
            let reqs = [
                PipelineRequest::new(&upd, &p1),
                PipelineRequest::new(&upd, &p2),
            ];
            conn.pipeline_transaction_collect_into(&tx, &reqs, 512, &mut out)
                .await
                .unwrap();
        }

        let region = Region::new(&GLOBAL);
        for r in 0..i32::try_from(ROUNDS).unwrap() {
            let meta = Jsonb(("bench", r));
            let amt = encode_numeric_str("99.95", 64).unwrap();
            let p1 = [
                Parameter::from(1_i64),
                Parameter::from("debit"),
                Parameter::from(&meta),
                Parameter::null(Oid::TEXT),
                amt.parameter(),
            ];
            let p2 = [
                Parameter::from(2_i64),
                Parameter::from("credit"),
                Parameter::from(&meta),
                Parameter::null(Oid::TEXT),
                amt.parameter(),
            ];
            let reqs = [
                PipelineRequest::new(&upd, &p1),
                PipelineRequest::new(&upd, &p2),
            ];
            conn.pipeline_transaction_collect_into(&tx, &reqs, 512, &mut out)
                .await
                .unwrap();
            assert_eq!(out.len(), 2);
            assert_eq!(out.first().unwrap().1.rows_affected, Some(1));
            assert_eq!(out.get(1).unwrap().1.rows_affected, Some(1));
        }
        let stats = region.change();
        assert_eq!(
            stats.reallocations, 0,
            "二级预烘焙 Bind + 多语句单往返事务融合路径稳态不得重分配，实际 {stats:?}"
        );
        assert_eq!(
            stats.allocations, stats.deallocations,
            "二级预烘焙 Bind + 多语句单往返事务融合路径不得残留堆块，实际 {stats:?}"
        );
        assert!(
            stats.allocations <= ROUNDS * COMPIO_DRIVER_ALLOCS_PER_ROUNDTRIP,
            "二级预烘焙 Bind + 多语句单往返事务融合路径客户端自身必须零堆分配，实际 {stats:?}"
        );

        conn.close().await.unwrap();
        peer.join();
    });
}
