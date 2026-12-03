//! 配对诊断轮的堆分配时序。设备 I/O 和线程调度开销只归入诊断轮。

use std::{
    ffi::OsString,
    fs::OpenOptions,
    io::{self, Cursor, Write},
    sync::{Barrier, mpsc},
    thread,
    time::{Duration, Instant},
};

use super::{ALLOC_OBSERVER, sample_alloc_stats, unix_millis};

fn write_sample(file: &mut impl Write, origin: Instant) -> io::Result<()> {
    let (count, bytes) = sample_alloc_stats();
    let mut storage = [0_u8; 128];
    let mut row = Cursor::new(storage.as_mut_slice());
    writeln!(
        row,
        "{},{},{count},{bytes}",
        unix_millis(),
        origin.elapsed().as_nanos()
    )?;
    let written = usize::try_from(row.position()).unwrap_or(storage.len());
    let slice = storage.get(..written).unwrap_or(&storage);
    file.write_all(slice)
}

pub(super) fn record(
    path: OsString,
    run: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)
        .map_err(|error| format!("无法创建堆时序文件：{}", error.kind()))?;
    writeln!(file, "unix_ms,monotonic_ns,alloc_count,alloc_bytes")
        .map_err(|error| format!("无法写入堆时序表头：{}", error.kind()))?;
    let origin = Instant::now();
    write_sample(&mut file, origin)
        .map_err(|error| format!("首条堆时序采样失败：{}", error.kind()))?;
    let ready = Barrier::new(2);
    thread::scope(|scope| {
        let (stop, receiver) = mpsc::channel::<()>();
        let ready_ref = &ready;
        let sampler = thread::Builder::new()
            .name("alloc-observer".into())
            .spawn_scoped(scope, move || {
                ALLOC_OBSERVER.set(true);
                ready_ref.wait();
                let period = Duration::from_millis(200);
                while receiver.recv_timeout(period) == Err(mpsc::RecvTimeoutError::Timeout) {
                    write_sample(&mut file, origin)?;
                }
                write_sample(&mut file, origin)
            })
            .map_err(|error| format!("无法启动堆时序采样：{}", error.kind()))?;
        ready.wait();
        // 发送端在正常结束、提前出错及展开栈时均析构，唤醒阻塞中的采样线程。
        let result = run();
        drop(stop);
        sampler
            .join()
            .map_err(|_| "堆时序采样线程异常退出".to_owned())?
            .map_err(|error| format!("堆时序采样失败：{}", error.kind()))?;
        result
    })
}
