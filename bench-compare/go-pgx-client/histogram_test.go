// 直方图与分位算法的单元测试：验证与 bench-compare/common/src/latency.rs 相同的分桶、精确尾部与分位口径。
package main

import (
	"context"
	"math/bits"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestBucketMappingRoundTrips(t *testing.T) {
	// 核对与 bench-compare/common/src/latency.rs 完全一致的各档位边界及桶宽误差上界。
	cases := [][2]uint64{
		{0, 1},
		{1, 1},
		{1_023, 1},
		{1_024, 8},
		{1_031, 8},
		{9_215, 8},
		{9_216, 64},
		{74_751, 64},
		{74_752, 512},
		{599_039, 512},
		{599_040, 4_096},
	}
	for _, tc := range cases {
		nanos, width := tc[0], tc[1]
		index := bucketIndex(nanos)
		if index < 0 || index >= bucketCount {
			t.Fatalf("nanos=%d 得到越界桶下标 %d", nanos, index)
		}
		upper := bucketUpper(index)
		if upper < nanos || upper-nanos > width {
			t.Fatalf("nanos=%d 的桶上界 %d 超出步长误差 %d", nanos, upper, width)
		}
	}
	if idx := bucketIndex(4_900_000_000); idx < 0 || idx >= bucketCount {
		t.Fatalf("大值分桶越界：%d", idx)
	}
}

func TestPercentilesResolveHundredMillionSamplesAndP99_999999(t *testing.T) {
	histogram := newLatency()
	const bulk uint64 = 99_999_990
	const bulkNs uint64 = 50_000
	bulkBucket := bucketIndex(bulkNs)
	histogram.buckets[bulkBucket] += bulk
	histogram.total += bulk
	histogram.sumHi, histogram.sumLo = bits.Mul64(bulk, bulkNs)
	histogram.max = bulkNs
	for tail := uint64(1); tail <= 10; tail++ {
		histogram.record(time.Duration(100_000 + tail*1_000))
	}
	if histogram.total != 100_000_000 {
		t.Fatalf("total=%d，期望 100000000", histogram.total)
	}
	pct := histogram.percentiles()
	if pct[8] != 109_000 {
		t.Fatalf("p99.999999=%d，期望 109000", pct[8])
	}
	if histogram.max != 110_000 {
		t.Fatalf("max=%d，期望 110000", histogram.max)
	}
}

func TestPercentilesResolveExactTail(t *testing.T) {
	histogram := newLatency()
	for value := uint64(0); value < 1_000; value++ {
		histogram.record(time.Duration(value * 1_000))
	}
	percentiles := histogram.percentiles()
	if percentiles[0] != 499_000 {
		t.Fatalf("p50=%d，期望 499000", percentiles[0])
	}
	if percentiles[1] != 899_000 {
		t.Fatalf("p90=%d，期望 899000", percentiles[1])
	}
	if percentiles[2] != 989_000 {
		t.Fatalf("p99=%d，期望 989000", percentiles[2])
	}
	if percentiles[6] != 999_000 {
		t.Fatalf("p99.9999=%d，期望精确尾部 999000", percentiles[6])
	}
	if percentiles[7] != 999_000 {
		t.Fatalf("p99.99999=%d，期望精确尾部 999000", percentiles[7])
	}
	if percentiles[8] != 999_000 {
		t.Fatalf("p99.999999=%d，期望精确尾部 999000", percentiles[8])
	}
	if histogram.max != 999_000 {
		t.Fatalf("max=%d，期望 999000", histogram.max)
	}
	if histogram.mean() != 499_500 {
		t.Fatalf("mean=%d，期望 499500", histogram.mean())
	}
}

func TestMergePreservesSumAndCount(t *testing.T) {
	left := newLatency()
	left.record(1_000 * time.Nanosecond)
	left.record(3_000 * time.Nanosecond)
	right := newLatency()
	right.record(2_000 * time.Nanosecond)
	left.merge(right)
	if left.total != 3 {
		t.Fatalf("total=%d，期望 3", left.total)
	}
	if left.mean() != 2_000 {
		t.Fatalf("mean=%d，期望 2000", left.mean())
	}
	if left.max != 3_000 {
		t.Fatalf("max=%d，期望 3000", left.max)
	}
}

// 覆盖预填与淘汰两条路径，计数器自身不能制造被归于客户端的堆分配。
func TestRecordingDoesNotAllocate(t *testing.T) {
	sample := time.Microsecond
	record := func(hist *latency) func() {
		return func() { sample += time.Nanosecond; hist.record(sample) }
	}
	hist := newLatency()
	if got := testing.AllocsPerRun(100, record(hist)); got != 0 {
		t.Errorf("精确尾部预填每次产生 %v 次分配", got)
	}
	for hist.exact.Len() < exactTail {
		record(hist)()
	}
	if got := testing.AllocsPerRun(100, record(hist)); got != 0 {
		t.Errorf("精确尾部淘汰每次产生 %v 次分配", got)
	}
}

func TestModeLabels(t *testing.T) {
	if supportsMode("tokio", "read", 1) || supportsMode("pgx", "unsupported", 1) ||
		supportsMode("pgxpool", "copy_in", 1) || supportsMode("pgx-batch", "read", 1) ||
		!supportsMode("pgx-batch", "read", 8) || !supportsMode("pgx-mux", "concurrency", 8) {
		t.Fatal("模式标签与实际执行路径不符")
	}
}

func TestSharedQuotaSatisfiesMinimumAndExactModes(t *testing.T) {
	now := time.Now()
	hard := now.Add(10 * time.Second)

	target := uint64(50_000)
	quota := newSharedQuota(target, false)
	var total atomic.Uint64
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			lq := quota.lane()
			var count uint64
			for lq.shouldContinue(now, hard, count) {
				count++
			}
			total.Add(count)
		}()
	}
	wg.Wait()
	if got := total.Load(); got < target {
		t.Fatalf("批量共享配额总完成数 %d 小于目标 %d", got, target)
	}

	exactTarget := uint64(10_000)
	exactQuota := newSharedQuota(exactTarget, true)
	var exactTotal atomic.Uint64
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			lq := exactQuota.lane()
			var count uint64
			for lq.shouldContinue(now, hard, count) {
				count++
			}
			exactTotal.Add(count)
		}()
	}
	wg.Wait()
	if got := exactTotal.Load(); got != exactTarget {
		t.Fatalf("精确配额总完成数 %d 不等于目标 %d", got, exactTarget)
	}
}

func TestMuxWindowRefillsAtItsDeclaredBoundary(t *testing.T) {
	for _, drain := range []bool{false, true} {
		requests := make(chan chan error, 5)
		attempts := make([]chan error, 5)
		for i := range attempts {
			attempts[i] = make(chan error, 1)
			requests <- attempts[i]
		}
		var received []chan error
		appendReply := func(reply chan error) { received = append(received, reply) }
		if err := fillMuxWindow(context.Background(), requests, 4, 0, drain, appendReply); err != nil {
			t.Fatal(err)
		}
		if len(received) != 4 {
			t.Fatal("首次提交没有遵守深度四的窗口")
		}
		if err := fillMuxWindow(context.Background(), requests, 4, 3, drain, appendReply); err != nil {
			t.Fatal(err)
		}
		if drain {
			if len(received) != 4 {
				t.Fatal("整批策略在尚有三个在途成员时提前取走新请求")
			}
			if err := fillMuxWindow(context.Background(), requests, 4, 0, true, appendReply); err != nil {
				t.Fatal(err)
			}
		}
		if len(received) != 5 {
			t.Fatal("空闲槽未接纳剩余请求")
		}
		for i := range received {
			if received[i] != attempts[i] {
				t.Fatal("请求交付顺序不符")
			}
		}
		if !supportsMode(map[bool]string{false: "pgx-mux", true: "pgx-mux-drain"}[drain], "concurrency", 4) {
			t.Fatal("多路复用模式标签与窗口深度不一致")
		}
	}
}

func TestHotPoolRetainsPrewarmedSessions(t *testing.T) {
	t.Setenv("CPG_HOST", "127.0.0.1")
	t.Setenv("CPG_UNIX_PATH", "")
	t.Setenv("CPG_PORT", "5432")
	t.Setenv("PGOPTIONS", "-c work_mem=64MB")
	t.Setenv("PGCHANNELBINDING", "disable")
	cfg, err := hotPoolConfig(runConfig{connections: 3, workload: "read"})
	if err != nil {
		t.Fatal("建立池配置失败")
	}
	if cfg.MaxConns != 3 || cfg.MinConns != 3 || cfg.MaxConnLifetime != 0 ||
		cfg.ShouldPing(context.Background(), pgxpool.ShouldPingParams{IdleDuration: 24 * time.Hour}) {
		t.Fatal("稳态池会轮换、缩容或额外探活")
	}
	if len(cfg.ConnConfig.RuntimeParams) != 0 || cfg.ConnConfig.ChannelBinding != "" || cfg.ConnConfig.LookupFunc == nil {
		t.Fatal("环境中的 PG* 参数泄漏进了连接配置或 LookupFunc 缺失")
	}
	ips, lookupErr := cfg.ConnConfig.LookupFunc(context.Background(), "ignored.invalid")
	if lookupErr != nil || len(ips) != 1 || ips[0] != "127.0.0.1" {
		t.Fatalf("预解析 LookupFunc 返回异常：ips=%v err=%v", ips, lookupErr)
	}
}
