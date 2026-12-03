// 每个登录都建立新套接字，到 PostgreSQL 就绪时取延迟，然后完整关闭。
package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"github.com/jackc/pgx/v5"
	"sync"
	"sync/atomic"
	"time"
)

func loginOnce(ctx context.Context, params *pgx.ConnConfig, start time.Time) (time.Duration, error) {
	conn, err := pgx.ConnectConfig(ctx, params)
	if err != nil {
		return 0, err
	}
	elapsed := time.Since(start)
	secure, ok := conn.PgConn().Conn().(*tls.Conn)
	valid := false
	if ok {
		state := secure.ConnectionState()
		valid = state.Version == tls.VersionTLS13 && state.CurveID == tls.MLKEM1024 && !state.DidResume && len(state.VerifiedChains) > 0
	}
	if err := conn.Close(ctx); err != nil {
		return 0, err
	}
	if !valid {
		return 0, fmt.Errorf("连接未执行经过校验的完整 TLS 1.3 握手")
	}
	return elapsed, nil
}

func runTLSConnect(ctx context.Context, cfg runConfig) {
	if cfg.client != "pgx" || cfg.inflight != 1 || cfg.concurrency != cfg.connections {
		fail("TLS 登录配置无效", fmt.Errorf("需要独立 pgx 连接槽及 D=1"))
	}
	params := benchConnectConfig(true)
	shardCount := maxInt(1, cfg.workers)
	shards := make([]sharedLatency, shardCount)
	for i := range shards {
		shards[i].hist = newLatency()
	}
	phase := func(seconds, maximum int, quota *sharedQuota, measured bool) error {
		var aborted atomic.Bool
		start := time.Now()
		deadline, hard := start.Add(time.Duration(seconds)*time.Second), start.Add(time.Duration(maximum)*time.Second)
		failures := make([]error, cfg.connections)
		var wg sync.WaitGroup
		for i := range cfg.connections {
			wg.Add(1)
			go func(index int) {
				defer wg.Done()
				var shard *sharedLatency
				var samples sampleBuffer
				if measured {
					shard = &shards[index%shardCount]
					defer samples.flush(shard)
				}
				lq := warmupQuota()
				if quota != nil {
					lq = quota.lane()
				}
				var completed uint64
				for !aborted.Load() {
					now := time.Now()
					if !lq.shouldContinueAt(now, deadline, hard, completed) {
						break
					}
					elapsed, err := loginOnce(ctx, params, now)
					if err != nil {
						failures[index] = err
						aborted.Store(true)
						return
					}
					completed++
					if measured {
						samples.record(elapsed, shard)
					}
				}
			}(i)
		}
		wg.Wait()
		for _, err := range failures {
			if err != nil {
				return err
			}
		}
		return nil
	}
	if cfg.warmup > 0 {
		if err := phase(cfg.warmup, cfg.warmup, nil, false); err != nil {
			fail("TLS 登录预热失败", err)
		}
	}
	quota := newSharedQuota(cfg.minSamples, false)
	before := beginProcessSample(cfg.iface)
	start := time.Now()
	err := phase(cfg.seconds, cfg.maxSeconds, quota, true)
	finish := time.Now()
	after := endProcessSample(cfg.iface)
	if err != nil {
		fail("TLS 登录失败", err)
	}
	merged := newLatency()
	for i := range shards {
		merged.merge(shards[i].hist)
	}
	if merged.total == 0 || merged.total < cfg.minSamples {
		fail("TLS 采样不足", fmt.Errorf("未达到有效观测门槛"))
	}
	emitCSV(cfg, merged.total, 0, merged, before, after, start, finish)
}
