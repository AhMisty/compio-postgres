//! 短时写入在所有连接空闲时核对预热提交数，再用原连接开始业务计时。

use std::{
    path::PathBuf,
    sync::{
        OnceLock,
        atomic::{AtomicU64, Ordering},
    },
};

// 对照程序的每个进程只执行一项负载。仅显式请求数据库基线核验时才建立此计数器。
static CONTROL: OnceLock<(PathBuf, AtomicU64)> = OnceLock::new();

pub(crate) fn configure(write_with_warmup: bool) -> Result<(), &'static str> {
    let Some(path) = std::env::var_os("CPG_WRITE_WARMUP_SOCKET").filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    if !cfg!(unix) || !write_with_warmup {
        return Err("写入预热核验需要 Unix、write 负载及非零预热时长");
    }
    CONTROL
        .set((PathBuf::from(path), AtomicU64::new(0)))
        .map_err(|_| "写入预热已经登记")
}

/// 每个任务在其最后一笔预热事务提交后汇总一次，计时路径不更新这个计数。
pub fn record(committed: u64) {
    if let Some((_, total)) = CONTROL.get()
        && total
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                n.checked_add(committed)
            })
            .is_err()
    {
        crate::latency::mark_failure(&"预热提交计数超出范围");
    }
}

#[cfg(unix)]
fn exchange(path: &std::path::Path, count: u64) -> std::io::Result<()> {
    use std::{
        io::{Error, ErrorKind, Read, Write},
        os::unix::net::UnixStream,
        time::Duration,
    };
    let mut socket = UnixStream::connect(path)?;
    let limit = Some(Duration::from_secs(180));
    socket.set_write_timeout(limit)?;
    socket.set_read_timeout(limit)?;
    writeln!(socket, "{count}")?;
    let mut answer = [0; 3];
    socket.read_exact(&mut answer)?;
    if &answer != b"GO\n" {
        return Err(Error::new(ErrorKind::InvalidData, "预热基线未获确认"));
    }
    Ok(())
}

/// 协调线程在预热屏障内调用，核验结束前不采集进程起点或释放计时任务。
pub fn synchronize() {
    #[cfg(unix)]
    if let Some((path, total)) = CONTROL.get()
        && exchange(path, total.load(Ordering::Relaxed)).is_err()
    {
        // 仍按正常顺序释放各道屏障。失败计数禁止接纳新工作及签发 CSV。
        crate::latency::mark_failure(&"写入预热基线核验失败");
    }
}
