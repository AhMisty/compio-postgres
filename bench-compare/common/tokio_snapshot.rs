//! 测量任务结束后，连接与语句保持存活，直至协调任务取得进程终态。

use tokio::sync::watch;

#[derive(Clone)]
pub(crate) struct LaneEnd {
    done: watch::Receiver<()>,
    observed: watch::Sender<()>,
}

pub(crate) struct Snapshot {
    pending: watch::Sender<()>,
    _hold: watch::Receiver<()>,
}

pub(crate) fn channel() -> (LaneEnd, Snapshot) {
    let (pending, done) = watch::channel(());
    let (observed, hold) = watch::channel(());
    (
        LaneEnd { done, observed },
        Snapshot {
            pending,
            _hold: hold,
        },
    )
}

impl LaneEnd {
    pub(crate) async fn finish(self) {
        // 最后一份接收端析构时通知协调任务，取消或展开中的任务也会归还名额。
        drop(self.done);
        self.observed.closed().await;
    }
}

impl Snapshot {
    pub(crate) async fn wait(&self) {
        self.pending.closed().await;
    }
}

#[cfg(test)]
mod tests {
    use std::{
        future::Future as _,
        pin::pin,
        task::{Context, Waker},
    };

    #[test]
    fn resources_wait_for_snapshot_and_cancelled_lanes_release_their_slot() {
        let (lane, snapshot) = super::channel();
        let cancelled = lane.clone();
        let mut context = Context::from_waker(Waker::noop());
        let mut finished = pin!(lane.finish());
        assert!(finished.as_mut().poll(&mut context).is_pending());
        {
            let mut ready = pin!(snapshot.wait());
            assert!(ready.as_mut().poll(&mut context).is_pending());
            drop(cancelled);
            assert!(ready.as_mut().poll(&mut context).is_ready());
        }
        assert!(finished.as_mut().poll(&mut context).is_pending());
        drop(snapshot);
        assert!(finished.as_mut().poll(&mut context).is_ready());
    }
}
