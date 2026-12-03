//! Tokio 登录 lane 的派生与回收。所有在途任务返回后才采集进程终态。
use crate::latency::{Latency, LoginPhase};
use tokio::task::JoinSet;

pub(crate) async fn lanes<F, Fut>(
    count: usize,
    phase: LoginPhase,
    lane: F,
) -> Result<Vec<Latency>, String>
where
    F: Fn(LoginPhase) -> Fut,
    Fut: Future<Output = Result<Latency, String>> + Send + 'static,
{
    let mut tasks = JoinSet::new();
    for _ in 0..count {
        tasks.spawn(lane(phase.clone()));
    }
    let mut results = Vec::with_capacity(count);
    let mut failure = None;
    while let Some(result) = tasks.join_next().await {
        match result
            .map_err(|_| "登录任务异常退出".to_owned())
            .and_then(|out| out)
        {
            Ok(histogram) => results.push(histogram),
            Err(error) => {
                failure.get_or_insert(error);
            }
        }
    }
    failure.map_or(Ok(results), Err)
}
