//! 对照基准客户端共享的延迟统计、进程指标采样、配额门控、单线程同步原语与后量子 TLS 1.3 配置。
#![cfg_attr(not(feature = "alloc-stats"), forbid(unsafe_code))]
#![cfg_attr(
    not(test),
    forbid(
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason,
        clippy::unwrap_used,
        clippy::unwrap_in_result,
        clippy::expect_used,
        clippy::panic,
        clippy::panic_in_result_fn,
        clippy::unreachable,
        clippy::indexing_slicing,
        clippy::missing_asserts_for_indexing,
        clippy::todo,
        clippy::unimplemented,
        clippy::dbg_macro,
        clippy::exit,
        clippy::mem_forget,
        clippy::empty_drop,
        clippy::infinite_loop,
        clippy::print_stdout,
        clippy::print_stderr,
        clippy::undocumented_unsafe_blocks,
        clippy::multiple_unsafe_ops_per_block
    )
)]

pub mod heap_trace;
pub mod latency;
pub mod local_sync;
mod login;
#[cfg(feature = "pqc-tls")]
pub mod pqc_tls;
#[cfg(feature = "tokio")]
pub mod tokio_login;
#[cfg(feature = "tokio")]
pub mod tokio_snapshot;
pub mod write_warmup;
