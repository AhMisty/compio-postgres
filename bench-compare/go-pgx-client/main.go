// pgx 对照基准客户端。
//
// 支持以下显式对照模式（通过 CPG_CLIENT_MODE 指定）：
// - pgx：直连 pgx.Conn；D>1 使用 pgconn.Pipeline 单条独立 Sync 滑动窗口流水线（与 compio/tokio 同口径）；
// - pgx-group：直连 pgconn.Pipeline 显式组级共享单 Sync（与 compio-group 同口径）；
// - pgx-batch：显式单 Sync 批处理（pgx.Batch，与 compio-group 同口径）；
// - pgxpool：pgxpool.Pool 独占借还连接池（inflight=1，与 compio-pool/deadpool/sqlx-pool 同口径）；
// - pgx-tx-pipeline：基于 pgconn.Pipeline 的单往返流水线写事务（仅用于独立 tx_pipeline 阶段，与 compio-tx-pipeline 同口径）；
// - pgx-mux / pgx-mux-drain：每条请求独立 Sync，分别按成员完成或整批排空后补位。
package main

import (
	"bufio"
	"bytes"
	"container/heap"
	"context"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net"
	"os"
	"runtime"
	"runtime/metrics"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	csvHeader  = "workload,client,connections,inflight,concurrency,workers,completed,payload_bytes,rate,rx_bytes_per_query,tx_bytes_per_query,client_cores,client_us_per_query,p50_ns,p90_ns,p99_ns,p999_ns,p9999_ns,p99999_ns,p999999_ns,p9999999_ns,p99999999_ns,max_ns,mean_ns,rss_kib,voluntary_switches,involuntary_switches,user_cpu_s,sys_cpu_s,syscr,syscw,alloc_count,alloc_bytes,started_unix_ms,finished_unix_ms,latency_samples,elapsed_ns"
	sqlRead    = "SELECT val FROM cpg_bench_read WHERE id = $1::int4"
	sqlCopyIn  = "COPY cpg_bench_copy (id, tag, payload) FROM STDIN (FORMAT text)"
	sqlCopyOut = "COPY cpg_bench_copy_out (id, tag, payload) TO STDOUT (FORMAT text)"
	wantValue  = int32(42)

	bucketsPerStage      = 1_024
	stages               = 10
	bucketCount          = stages * bucketsPerStage
	exactTail            = 16_384
	pipelineDeadlineMask = uint64(15)
)

var (
	percentileDefinitions = [9][2]uint64{
		{50, 100},
		{90, 100},
		{99, 100},
		{999, 1_000},
		{9_999, 10_000},
		{99_999, 100_000},
		{999_999, 1_000_000},
		{9_999_999, 10_000_000},
		{99_999_999, 100_000_000},
	}
	fixedReadParamFormats  = []int16{pgx.BinaryFormatCode}
	fixedReadResultFmts    = []int16{pgx.BinaryFormatCode}
	fixedWriteParamFormats = []int16{pgx.BinaryFormatCode, pgx.BinaryFormatCode, pgx.BinaryFormatCode}
	fixedWriteResultFmts   = []int16{pgx.BinaryFormatCode, pgx.BinaryFormatCode}
)

type runConfig struct {
	workload      string
	client        string
	connections   int
	inflight      int
	concurrency   int
	workers       int
	seconds       int
	warmup        int
	minSamples    uint64
	maxSeconds    int
	iface         string
	histogramPath string
	writeWarmup   *writeWarmup
}

func clearAmbientPGEnv() {
	for _, key := range []string{
		"PGHOST", "PGHOSTADDR", "PGPORT", "PGDATABASE", "PGUSER", "PGPASSWORD",
		"PGPASSFILE", "PGSERVICE", "PGSERVICEFILE", "PGSSLMODE", "PGSSLROOTCERT",
		"PGSSLCERT", "PGSSLKEY", "PGCHANNELBINDING", "PGAPPNAME", "PGCONNECT_TIMEOUT",
		"PGOPTIONS",
	} {
		_ = os.Unsetenv(key)
	}
}

const usageLine = "用法：compare-pgx [-h | --help | <连接数> <每连接在途> <测量秒数> [预热秒数]]；环境变量见 bench-compare/README.md\n"

func checkCLIHelpOrArity(args []string, stdout, stderr io.Writer) (int, bool) {
	if len(args) == 2 && (args[1] == "-h" || args[1] == "--help") {
		if _, err := io.WriteString(stdout, usageLine); err != nil {
			return 1, true
		}
		return 0, true
	}
	hasHelp := false
	if len(args) > 1 {
		for _, arg := range args[1:] {
			if arg == "-h" || arg == "--help" {
				hasHelp = true
				break
			}
		}
	}
	if len(args) < 4 || len(args) > 5 || hasHelp {
		_, _ = io.WriteString(stderr, usageLine)
		return 2, true
	}
	return 0, false
}

func main() {
	clearAmbientPGEnv()
	if code, handled := checkCLIHelpOrArity(os.Args, os.Stdout, os.Stderr); handled {
		os.Exit(code)
	}
	connections := mustInt(os.Args[1], "连接数")
	inflight := mustInt(os.Args[2], "每连接在途")
	seconds := mustInt(os.Args[3], "测量秒数")
	warmup := 5
	if len(os.Args) == 5 {
		warmup = mustInt(os.Args[4], "预热秒数")
	}
	if connections <= 0 || inflight <= 0 || seconds <= 0 || warmup < 0 {
		fmt.Fprintf(os.Stderr, "参数必须合法且为正数\n")
		os.Exit(2)
	}
	workload := envString("CPG_WORKLOAD", "read")
	clientMode := envString("CPG_CLIENT_MODE", "pgx")
	if connections > int(^uint(0)>>1)/inflight {
		failArgs("在途容量超出范围")
	}
	workers := envInt("CPG_WORKERS", minInt(2, connections))
	concurrency := envInt("CPG_CONCURRENCY", connections*inflight)
	if !supportsMode(clientMode, workload, inflight) || workers > connections ||
		(workload != "concurrency" && concurrency != connections*inflight) {
		failArgs("此客户端无法按选定的负载、深度和任务数运行该模式")
	}
	minSamples := envUint64("CPG_MIN_SAMPLES", 0)
	maximumDurationSeconds := uint64((1<<63 - 1) / int64(time.Second))
	if uint64(seconds) > maximumDurationSeconds || uint64(warmup) > maximumDurationSeconds {
		failArgs("运行时间超出范围")
	}
	defaultMaxSeconds := 600
	if uint64(seconds) <= maximumDurationSeconds/4 && seconds*4 > defaultMaxSeconds {
		defaultMaxSeconds = seconds * 4
	}
	maxSeconds := envInt("CPG_MAX_SECONDS", defaultMaxSeconds)
	if uint64(maxSeconds) > maximumDurationSeconds {
		failArgs("运行时间超出范围")
	}
	runtime.GOMAXPROCS(workers)

	cfg := runConfig{
		workload:    workload,
		client:      clientMode,
		connections: connections,
		inflight:    inflight,
		concurrency: concurrency,
		workers:     workers,
		seconds:     seconds,
		warmup:      warmup,
		minSamples:  minSamples,
		maxSeconds:  maxSeconds,
		iface:       defaultInterface(),
	}

	flag := os.Getenv("CPG_COPY_IN_SEGMENT")
	cfg.histogramPath = os.Getenv("CPG_HISTOGRAM_PATH")
	if (flag != "" && flag != "0" && flag != "1") || (flag == "1") != (cfg.histogramPath != "") {
		failArgs("分段直方图配置无效")
	}
	if flag == "1" {
		batchRows := uint64(envInt("CPG_COPY_IN_ROWS", 1000))
		if cfg.workload != "copy_in" || cfg.warmup != 0 || cfg.inflight != 1 ||
			cfg.concurrency != cfg.connections || cfg.connections%cfg.workers != 0 ||
			cfg.minSamples == 0 || batchRows == 0 || cfg.minSamples%batchRows != 0 ||
			(cfg.minSamples/batchRows)%uint64(cfg.connections) != 0 {
			failArgs("分段参数无效")
		}
		cfg.seconds = 0
	}

	if path := os.Getenv("CPG_WRITE_WARMUP_SOCKET"); path != "" {
		if runtime.GOOS == "windows" || workload != "write" || warmup <= 0 {
			failArgs("写入预热核验需要 Unix、write 负载及非零预热时长")
		}
		cfg.writeWarmup = &writeWarmup{path: path}
	}
	if err := withHeapTrace(func() {
		ctx := context.Background()
		switch {
		case cfg.workload == "tls_connect":
			runTLSConnect(ctx, cfg)
		case cfg.client == "pgx-mux" || cfg.client == "pgx-mux-drain":
			runMux(ctx, cfg)
		case cfg.client == "pgxpool":
			runPool(ctx, cfg)
		default:
			runDirect(ctx, cfg)
		}
	}); err != nil {
		fail("堆分配时序失败", err)
	}
}

func supportsMode(mode, workload string, depth int) bool {
	switch mode {
	case "pgx":
		switch workload {
		case "read", "tls":
			return true
		case "write", "copy_in", "copy_out", "tls_connect":
			return depth == 1
		}
	case "pgxpool":
		return depth == 1 && (workload == "read" || workload == "write" || workload == "tls" || workload == "concurrency")
	case "pgx-batch", "pgx-group":
		return depth > 1 && workload == "read"
	case "pgx-tx-pipeline":
		return depth == 1 && workload == "write"
	case "pgx-mux", "pgx-mux-drain":
		return depth > 1 && workload == "concurrency"
	}
	return false
}

type preparedSet struct {
	main   *pgconn.StatementDescription
	begin  *pgconn.StatementDescription
	commit *pgconn.StatementDescription
}

func prepareForWorkload(ctx context.Context, conn *pgx.Conn, workload, clientMode string) (preparedSet, error) {
	if workload == "tls" {
		secure, ok := conn.PgConn().Conn().(*tls.Conn)
		if !ok {
			return preparedSet{}, fmt.Errorf("TLS 工作负载连接并非 *tls.Conn")
		}
		state := secure.ConnectionState()
		if state.Version != tls.VersionTLS13 || state.CurveID != tls.MLKEM1024 || state.DidResume || len(state.VerifiedChains) == 0 {
			return preparedSet{}, fmt.Errorf("连接未协商纯后量子 TLS 1.3 (MLKEM1024)")
		}
	}
	var name, sql string
	switch workload {
	case "read", "tls", "concurrency":
		name, sql = "bench_read", sqlRead
	case "write":
		name, sql = "bench_write", sqlWrite
	case "copy_in", "copy_out":
		return preparedSet{}, nil
	default:
		return preparedSet{}, fmt.Errorf("负载未使用预备语句")
	}
	desc, err := conn.Prepare(ctx, name, sql)
	if err != nil {
		return preparedSet{}, err
	}
	if workload == "write" && (!slices.Equal(desc.ParamOIDs, []uint32{pgtype.Int8OID, pgtype.Int4OID, pgtype.Int4OID}) ||
		len(desc.Fields) != 2 || desc.Fields[0].Name != "bal" || desc.Fields[0].DataTypeOID != pgtype.Int8OID ||
		desc.Fields[1].Name != "ver" || desc.Fields[1].DataTypeOID != pgtype.Int4OID) {
		return preparedSet{}, fmt.Errorf("写事务的参数或返回列与夹具结构不符")
	}
	set := preparedSet{main: desc}
	if clientMode == "pgx-tx-pipeline" {
		beginDesc, err := conn.Prepare(ctx, "bench_begin", "BEGIN")
		if err != nil {
			return preparedSet{}, err
		}
		commitDesc, err := conn.Prepare(ctx, "bench_commit", "COMMIT")
		if err != nil {
			return preparedSet{}, err
		}
		set.begin = beginDesc
		set.commit = commitDesc
	}
	return set, nil
}

func runDirect(ctx context.Context, cfg runConfig) {
	connCfg := benchConnectConfig(cfg.workload == "tls")
	conns := make([]*pgx.Conn, 0, cfg.connections)
	descs := make([]preparedSet, 0, cfg.connections)
	for range cfg.connections {
		c, err := pgx.ConnectConfig(ctx, connCfg)
		if err != nil {
			fail("建连失败", err)
		}
		desc, err := prepareForWorkload(ctx, c, cfg.workload, cfg.client)
		if err != nil {
			fail("准备本轮语句失败", err)
		}
		conns = append(conns, c)
		descs = append(descs, desc)
	}
	defer func() {
		for _, c := range conns {
			_ = c.Close(ctx)
		}
	}()

	var copyInPayload []byte
	if cfg.workload == "copy_in" {
		copyInPayload = buildCopyInPayload(envInt("CPG_COPY_IN_ROWS", 1000))
	}
	copyOutRows := envInt("CPG_COPY_OUT_ROWS", 200000)
	writeRows := envInt("CPG_WRITE_ROWS", 200000)

	quotaTarget := cfg.minSamples
	if cfg.histogramPath != "" {
		batchRows := uint64(maxInt(1, envInt("CPG_COPY_IN_ROWS", 1000)))
		quotaTarget = cfg.minSamples / batchRows
	}
	quota := newSharedQuota(quotaTarget, cfg.histogramPath != "")
	// 高连接数 D=1（如 write C=64）共享 64 字节填充直方图分片，避免 64×208 KiB 常驻内存开销；
	// 高吞吐流水线与低连接数直连保持每连接无锁直方图，消除高频归并锁竞争。
	useShards := cfg.inflight == 1 && len(conns) > 16 && cfg.workload != "copy_out"
	var hists []*latency
	var shards []sharedLatency
	if useShards {
		shards = make([]sharedLatency, maxInt(1, cfg.workers))
		for i := range shards {
			shards[i].hist = newLatency()
		}
	} else {
		hists = make([]*latency, len(conns))
		for i := range hists {
			hists[i] = newLatency()
		}
	}

	results := make([]laneResult, len(conns))
	var warmDone, measDone sync.WaitGroup
	startGo := make(chan struct{})
	for index, conn := range conns {
		desc := descs[index]
		warmDone.Add(1)
		measDone.Add(1)
		go func(index int, conn *pgx.Conn, desc preparedSet) {
			defer measDone.Done()
			var starts []time.Time
			if cfg.inflight > 1 {
				starts = make([]time.Time, cfg.inflight)
			}
			var warmErr error
			if cfg.warmup > 0 {
				warmDl := time.Now().Add(time.Duration(cfg.warmup) * time.Second)
				var committed uint64
				committed, _, warmErr = runLane(ctx, cfg, conn, desc, index, len(conns), writeRows, copyInPayload, copyOutRows, warmDl, warmDl, warmupQuota(), nil, starts)
				cfg.writeWarmup.record(committed)
			}
			if warmErr != nil {
				admissionStopped.Store(true)
			}
			warmDone.Done()
			<-startGo
			if warmErr != nil || admissionStopped.Load() {
				results[index] = laneResult{err: warmErr}
				return
			}
			dl := time.Now().Add(time.Duration(cfg.seconds) * time.Second)
			hardDl := time.Now().Add(time.Duration(cfg.maxSeconds) * time.Second)
			var rec laneRecorder
			if useShards {
				rec.shard = &shards[index%len(shards)]
				defer rec.flush()
			} else {
				rec.direct = hists[index]
			}
			c, b, err := runLane(ctx, cfg, conn, desc, index, len(conns), writeRows, copyInPayload, copyOutRows, dl, hardDl, quota.lane(), &rec, starts)
			if err != nil {
				admissionStopped.Store(true)
			}
			results[index] = laneResult{completed: c, payloadBytes: b, err: err}
		}(index, conn, desc)
	}

	warmDone.Wait()
	if !admissionStopped.Load() {
		if err := cfg.writeWarmup.synchronize(); err != nil {
			fail("写入预热基线核验失败", err)
		}
	}
	before := beginProcessSample(cfg.iface)
	started := time.Now()
	close(startGo)
	measDone.Wait()
	finished := time.Now()
	after := endProcessSample(cfg.iface)

	merged := newLatency()
	var totalCompleted, totalBytes uint64
	for _, r := range results {
		if r.err != nil {
			fail("测量失败", r.err)
		}
		totalCompleted += r.completed
		totalBytes += r.payloadBytes
	}
	if useShards {
		for i := range shards {
			merged.merge(shards[i].hist)
		}
	} else {
		for _, h := range hists {
			merged.merge(h)
		}
	}
	emitCSV(cfg, totalCompleted, totalBytes, merged, before, after, started, finished)
}

func hotPoolConfig(cfg runConfig) (*pgxpool.Config, error) {
	poolCfg, err := pgxpool.ParseConfig("")
	if err != nil {
		return nil, fmt.Errorf("解析池配置失败：%w", err)
	}
	if uint64(cfg.connections) > uint64(1<<31-1) {
		return nil, fmt.Errorf("池连接数超出支持范围")
	}
	poolCfg.ConnConfig = benchConnectConfig(cfg.workload == "tls")
	// 池在稳态窗口内保留已预热的会话。固定 min/max 槽数并拉长后台健康检查周期，阻止按空闲时长缩池或每分钟锁池扫空。
	poolCfg.MaxConns = int32(cfg.connections)
	poolCfg.MinConns = int32(cfg.connections)
	poolCfg.MaxConnLifetime = 0
	poolCfg.MaxConnIdleTime = 0
	poolCfg.HealthCheckPeriod = 24 * time.Hour
	poolCfg.ShouldPing = func(context.Context, pgxpool.ShouldPingParams) bool { return false }
	poolCfg.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
		_, err := prepareForWorkload(ctx, c, cfg.workload, cfg.client)
		return err
	}
	return poolCfg, nil
}

// runPool 运行独占借还连接池，每条连接只有一个在途请求。
func runPool(ctx context.Context, cfg runConfig) {
	poolCfg, err := hotPoolConfig(cfg)
	if err != nil {
		fail("配置 pgxpool 失败", err)
	}
	tasks := cfg.concurrency
	shardCount := minInt(tasks, maxInt(1, cfg.workers))
	shards := make([]sharedLatency, shardCount)
	for i := range shards {
		shards[i].hist = newLatency()
	}
	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		fail("创建 pgxpool 失败", err)
	}
	defer pool.Close()

	// 预热全部连接槽位，在测量窗口前建立全部底层连接。
	prewarm := make([]*pgxpool.Conn, 0, cfg.connections)
	for range cfg.connections {
		ac, err := pool.Acquire(ctx)
		if err != nil {
			fail("pgxpool 预热连接失败", err)
		}
		prewarm = append(prewarm, ac)
	}
	for _, ac := range prewarm {
		ac.Release()
	}

	writeRows := envInt("CPG_WRITE_ROWS", 200000)
	quota := newSharedQuota(cfg.minSamples, false)

	results := make([]laneResult, tasks)
	var warmDone, measDone sync.WaitGroup
	startGo := make(chan struct{})
	for id := range tasks {
		warmDone.Add(1)
		measDone.Add(1)
		go func(taskID int) {
			defer measDone.Done()
			var warmErr error
			if cfg.warmup > 0 {
				warmDl := time.Now().Add(time.Duration(cfg.warmup) * time.Second)
				var iter uint64
				for time.Now().Before(warmDl) {
					if _, err := execPoolOnce(ctx, cfg.workload, pool, taskID, iter, tasks, writeRows); err != nil {
						warmErr = err
						break
					}
					iter++
				}
				cfg.writeWarmup.record(iter)
			}
			if warmErr != nil {
				admissionStopped.Store(true)
			}
			warmDone.Done()
			<-startGo
			if warmErr != nil || admissionStopped.Load() {
				results[taskID] = laneResult{err: warmErr}
				return
			}
			dl := time.Now().Add(time.Duration(cfg.seconds) * time.Second)
			hardDl := time.Now().Add(time.Duration(cfg.maxSeconds) * time.Second)
			shard := &shards[taskID%shardCount]
			var samples sampleBuffer
			defer samples.flush(shard)
			lq := quota.lane()
			var count, payload uint64
			started := time.Now()
			for {
				if !lq.shouldContinueAt(started, dl, hardDl, count) {
					break
				}
				b, err := execPoolOnce(ctx, cfg.workload, pool, taskID, count, tasks, writeRows)
				if err != nil {
					admissionStopped.Store(true)
					results[taskID] = laneResult{err: err}
					return
				}
				finished := time.Now()
				samples.record(finished.Sub(started), shard)
				started = finished
				count++
				payload += b
			}
			results[taskID] = laneResult{completed: count, payloadBytes: payload}
		}(id)
	}

	warmDone.Wait()
	if !admissionStopped.Load() {
		if err := cfg.writeWarmup.synchronize(); err != nil {
			fail("写入预热基线核验失败", err)
		}
	}
	before := beginProcessSample(cfg.iface)
	started := time.Now()
	close(startGo)
	measDone.Wait()
	finished := time.Now()
	after := endProcessSample(cfg.iface)

	var totalCompleted, totalBytes uint64
	for _, r := range results {
		if r.err != nil {
			fail("测量失败", r.err)
		}
		totalCompleted += r.completed
		totalBytes += r.payloadBytes
	}
	merged := newLatency()
	for i := range shards {
		merged.merge(shards[i].hist)
	}
	emitCSV(cfg, totalCompleted, totalBytes, merged, before, after, started, finished)
}

//go:embed write.sql
var writeSource string

var sqlWrite = strings.TrimRight(writeSource, "\r\n")

func writeOnce(ctx context.Context, conn *pgx.Conn, key int32) error {
	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	var bal int64
	var ver int32
	if err := tx.QueryRow(ctx, "bench_write", int64(1), int32(1), key).Scan(&bal, &ver); err != nil {
		_ = tx.Rollback(ctx)
		return err
	}
	if ver <= 0 || bal != int64(ver) {
		_ = tx.Rollback(ctx)
		return fmt.Errorf("更新返回值异常")
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	return nil
}

func execPoolOnce(
	ctx context.Context,
	workload string,
	pool *pgxpool.Pool,
	taskID int,
	iter uint64,
	tasks int,
	writeRows int,
) (uint64, error) {
	ac, err := pool.Acquire(ctx)
	if err != nil {
		return 0, err
	}
	defer ac.Release()
	conn := ac.Conn()

	var payload uint64
	if workload == "write" {
		key := writeKey(taskID, iter, tasks, writeRows)
		if err := writeOnce(ctx, conn, key); err != nil {
			return 0, err
		}
		payload = 12
	} else {
		var out int32
		if err := conn.QueryRow(ctx, "bench_read", wantValue).Scan(&out); err != nil {
			return 0, err
		}
		if out != wantValue {
			return 0, fmt.Errorf("返回值不符")
		}
		payload = 4
	}
	return payload, nil
}

// 各调用协程在收到答复后计时。定长缓冲按批归并，按 64 字节缓存行填充消除多核锁伪共享。
type sharedLatency struct {
	mu   sync.Mutex
	hist *latency
	_    [48]byte
}

type sampleBuffer struct {
	values [256]time.Duration
	used   int
}

func (b *sampleBuffer) record(d time.Duration, into *sharedLatency) {
	b.values[b.used] = d
	b.used++
	if b.used == len(b.values) {
		b.flush(into)
	}
}

func (b *sampleBuffer) flush(into *sharedLatency) {
	if into == nil || b.used == 0 {
		return
	}
	into.mu.Lock()
	for _, value := range b.values[:b.used] {
		into.hist.record(value)
	}
	into.mu.Unlock()
	b.used = 0
}

func submit(ctx context.Context, requests chan<- chan error, reply chan error) error {
	select {
	case requests <- reply:
	case <-ctx.Done():
		return context.Cause(ctx)
	}
	select {
	case err := <-reply:
		return err
	case <-ctx.Done():
		return context.Cause(ctx)
	}
}

// 空窗必须等待一个请求；其余槽位只接收已就绪的调用者，不为凑齐一批延迟提交。
func fillMuxWindow(ctx context.Context, requests <-chan chan error, depth, active int, drain bool, enqueue func(chan error)) error {
	if drain && active != 0 {
		return nil
	}
	if active == 0 {
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case request, ok := <-requests:
			if !ok {
				return nil
			}
			enqueue(request)
			active++
		}
	}
	for active < depth {
		select {
		case request, ok := <-requests:
			if !ok {
				return nil
			}
			enqueue(request)
			active++
		default:
			return nil
		}
	}
	return nil
}

// 每个回复槽对应一条已入队请求，两种补位策略都按真实的单条 ReadyForQuery 交付。
func serveMux(ctx context.Context, p *pgconn.Pipeline, sd *pgconn.StatementDescription, requests <-chan chan error, depth int, drain bool) error {
	replies := make([]chan error, depth)
	head, tail, active, unsent := 0, 0, 0, 0
	stride := pipelineFlushStride(depth)
	var params readParamBuf
	enqueue := func(reply chan error) {
		replies[tail] = reply
		tail = nextSlot(tail, depth)
		params.queueRead(p, sd, wantValue)
		p.SendPipelineSync()
		active++
		unsent++
	}
	for {
		if err := fillMuxWindow(ctx, requests, depth, active, drain, enqueue); err != nil {
			return err
		}
		if active == 0 {
			return nil
		}
		// 未占满的窗口立即刷出；饱和滑窗在有足够补位请求或旧请求耗尽时合并发送。
		if unsent > 0 && (drain || unsent >= stride || unsent == active || active < depth) {
			if err := p.Flush(); err != nil {
				return err
			}
			unsent = 0
		}
		if err := readSinglePipelineResult(p); err != nil {
			return err
		}
		replies[head] <- nil
		replies[head] = nil
		head = nextSlot(head, depth)
		active--
	}
}

// runMux 使用每连接有界的滑动窗口接受并发请求，每条点查独立 Sync，
// 与 compio-service、tokio-mux、tokio-tpc-mux 构成同并发度对等赛道。
func runMux(ctx context.Context, cfg runConfig) {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	if cfg.workload != "concurrency" {
		fail("参数错误", fmt.Errorf("pgx-mux 仅支持 concurrency 负载"))
	}
	connCfg := benchConnectConfig(cfg.workload == "tls")
	conns := make([]*pgx.Conn, 0, cfg.connections)
	descs := make([]*pgconn.StatementDescription, 0, cfg.connections)
	for range cfg.connections {
		c, err := pgx.ConnectConfig(ctx, connCfg)
		if err != nil {
			fail("建连失败", err)
		}
		desc, err := prepareForWorkload(ctx, c, cfg.workload, cfg.client)
		if err != nil {
			fail("准备本轮语句失败", err)
		}
		conns = append(conns, c)
		descs = append(descs, desc.main)
	}
	defer func() {
		for _, c := range conns {
			_ = c.Close(ctx)
		}
	}()

	perConnCap := maxInt(cfg.concurrency/len(conns)+2, cfg.inflight) + 2
	reqChs := make([]chan chan error, len(conns))
	for i := range reqChs {
		reqChs[i] = make(chan chan error, perConnCap)
	}
	tasks := cfg.concurrency
	shardCount := minInt(tasks, maxInt(1, cfg.workers))
	shards := make([]sharedLatency, shardCount)
	for i := range shards {
		shards[i].hist = newLatency()
	}
	workerErrs := make([]error, len(conns))
	var workerWg sync.WaitGroup
	for idx, conn := range conns {
		desc := descs[idx]
		ch := reqChs[idx]
		workerWg.Add(1)
		go func(workerIdx int, conn *pgx.Conn, desc *pgconn.StatementDescription, reqCh <-chan chan error) {
			defer workerWg.Done()
			pipeline := conn.PgConn().StartPipeline(ctx)
			err := serveMux(ctx, pipeline, desc, reqCh, cfg.inflight, cfg.client == "pgx-mux-drain")
			if err != nil {
				cancel(err)
			}
			if closeErr := pipeline.Close(); err == nil && closeErr != nil {
				err = closeErr
				cancel(err)
			}
			workerErrs[workerIdx] = err
		}(idx, conn, desc, ch)
	}

	quota := newSharedQuota(cfg.minSamples, false)
	results := make([]laneResult, tasks)
	var warmDone, measDone sync.WaitGroup
	startGo := make(chan struct{})
	for id := range tasks {
		warmDone.Add(1)
		measDone.Add(1)
		go func(taskID int) {
			defer measDone.Done()
			reqCh := reqChs[taskID%len(reqChs)]
			reply := make(chan error, 1)
			var warmErr error
			if cfg.warmup > 0 {
				warmDl := time.Now().Add(time.Duration(cfg.warmup) * time.Second)
				for time.Now().Before(warmDl) {
					if err := submit(ctx, reqCh, reply); err != nil {
						warmErr = err
						break
					}
				}
			}
			if warmErr != nil {
				admissionStopped.Store(true)
			}
			warmDone.Done()
			<-startGo
			if warmErr != nil || admissionStopped.Load() {
				results[taskID] = laneResult{err: warmErr}
				return
			}
			dl := time.Now().Add(time.Duration(cfg.seconds) * time.Second)
			hardDl := time.Now().Add(time.Duration(cfg.maxSeconds) * time.Second)
			shard := &shards[taskID%shardCount]
			var samples sampleBuffer
			defer samples.flush(shard)
			lq := quota.lane()
			var count uint64
			started := time.Now()
			for {
				if !lq.shouldContinueAt(started, dl, hardDl, count) {
					break
				}
				if err := submit(ctx, reqCh, reply); err != nil {
					admissionStopped.Store(true)
					results[taskID] = laneResult{err: err}
					return
				}
				finished := time.Now()
				samples.record(finished.Sub(started), shard)
				started = finished
				count++
			}
			results[taskID] = laneResult{completed: count, payloadBytes: count * 4}
		}(id)
	}

	warmDone.Wait()
	before := beginProcessSample(cfg.iface)
	started := time.Now()
	close(startGo)
	measDone.Wait()
	finished := time.Now()
	after := endProcessSample(cfg.iface)
	for _, ch := range reqChs {
		close(ch)
	}
	workerWg.Wait()

	var totalCompleted, totalBytes uint64
	for _, r := range results {
		if r.err != nil {
			fail("测量失败", r.err)
		}
		totalCompleted += r.completed
		totalBytes += r.payloadBytes
	}
	for _, err := range workerErrs {
		if err != nil {
			fail("连接 worker 失败", err)
		}
	}
	merged := newLatency()
	for i := range shards {
		merged.merge(shards[i].hist)
	}
	emitCSV(cfg, totalCompleted, totalBytes, merged, before, after, started, finished)
}

func parseUnixEndpoint(raw string) (string, uint16, error) {
	if !strings.HasPrefix(raw, "/") {
		return "", 0, errors.New("CPG_UNIX_PATH 须为绝对路径")
	}
	idx := strings.LastIndexByte(raw, '/')
	if idx < 0 || idx == len(raw)-1 {
		return "", 0, errors.New("CPG_UNIX_PATH 须指向套接字文件")
	}
	dir := raw[:idx]
	if dir == "" {
		dir = "/"
	}
	fileName := raw[idx+1:]
	portText, ok := strings.CutPrefix(fileName, ".s.PGSQL.")
	if !ok {
		return "", 0, errors.New("CPG_UNIX_PATH 须使用 PostgreSQL 标准套接字名 .s.PGSQL.<port>")
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return "", 0, errors.New("Unix 套接字端口无效")
	}
	return dir, uint16(port), nil
}

func benchConnectConfig(useTls bool) *pgx.ConnConfig {
	clearAmbientPGEnv()
	user := envString("CPG_USER", "postgres")
	password := os.Getenv("CPG_PASSWORD")
	database := envString("CPG_DATABASE", "postgres")
	config, err := pgx.ParseConfig("")
	if err != nil {
		fail("解析连接参数失败", err)
	}
	config.Fallbacks = nil
	config.RuntimeParams = map[string]string{}
	config.ChannelBinding = ""
	config.SSLNegotiation = ""
	config.ConnectTimeout = 0
	config.User = user
	config.Password = password
	config.Database = database
	config.MinProtocolVersion = "3.2"
	config.MaxProtocolVersion = "3.2"
	if unixPath := strings.TrimSpace(os.Getenv("CPG_UNIX_PATH")); unixPath != "" {
		if useTls {
			fail("Unix 域套接字不支持 TLS 工作负载", errors.New("非法传输组合"))
		}
		if runtime.GOOS == "windows" {
			fail("Unix 域套接字仅支持 Unix 平台", errors.New("不支持的平台"))
		}
		dir, port, err := parseUnixEndpoint(unixPath)
		if err != nil {
			fail("CPG_UNIX_PATH 无效", err)
		}
		config.Host = dir
		config.Port = port
		config.TLSConfig = nil
		config.DialFunc = func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", unixPath)
		}
		return config
	}
	host := envString("CPG_HOST", "127.0.0.1")
	portText := envString("CPG_PORT", "5432")
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		fail("CPG_PORT 不是合法端口", err)
	}
	config.Host = host
	config.Port = uint16(port)
	dialTarget := net.JoinHostPort(host, strconv.FormatUint(port, 10))
	resolvedAddr, err := net.ResolveTCPAddr("tcp", dialTarget)
	if err != nil {
		fail("解析数据库端点失败", err)
	}
	resolvedTarget := resolvedAddr.String()
	resolvedIPs := []string{resolvedAddr.IP.String()}
	config.LookupFunc = func(context.Context, string) ([]string, error) {
		return resolvedIPs, nil
	}
	config.DialFunc = func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		conn, err := d.DialContext(ctx, "tcp", resolvedTarget)
		if err == nil {
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.SetNoDelay(true)
			}
		}
		return conn, err
	}
	if useTls {
		config.SSLNegotiation = "postgres"
		caPath := envString("CPG_TLS_CA_PEM", "/root/cpg-bench/tls/ca.pem")
		serverName := envString("CPG_TLS_SERVER_NAME", "postgres.local")
		caPem, err := os.ReadFile(caPath)
		if err != nil {
			fail("读取 CA 证书失败", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPem) {
			fail("解析 CA 证书失败", fmt.Errorf("无效 PEM 证书"))
		}
		config.ChannelBinding = "require"
		config.TLSConfig = &tls.Config{
			RootCAs:            pool,
			ServerName:         serverName,
			MinVersion:         tls.VersionTLS13,
			MaxVersion:         tls.VersionTLS13,
			CurvePreferences:   []tls.CurveID{tls.MLKEM1024},
			ClientSessionCache: nil,
		}
	} else {
		config.TLSConfig = nil
	}
	return config
}

type laneResult struct {
	completed    uint64
	payloadBytes uint64
	err          error
}

// readParamBuf 复用单条连接的 4 字节大端参数与切片头，配合 SendQueryStatement 免去每条查询的 Describe 往返与切片逃逸。
type readParamBuf struct {
	raw    [4]byte
	values [1][]byte
}

func (b *readParamBuf) queueRead(pipeline *pgconn.Pipeline, sd *pgconn.StatementDescription, id int32) {
	binary.BigEndian.PutUint32(b.raw[:], uint32(id))
	b.values[0] = b.raw[:]
	pipeline.SendQueryStatement(sd, b.values[:], fixedReadParamFormats, fixedReadResultFmts)
}

func readPipelineRowResult(pipeline *pgconn.Pipeline) error {
	res, err := pipeline.GetResults()
	if err != nil {
		return fmt.Errorf("流水线查询失败：%w", err)
	}
	rr, ok := res.(*pgconn.ResultReader)
	if !ok {
		return fmt.Errorf("期望 ResultReader，实际 %T", res)
	}
	if !rr.NextRow() {
		_, closeErr := rr.Close()
		if closeErr != nil {
			return fmt.Errorf("读取行失败：%w", closeErr)
		}
		return fmt.Errorf("查询未返回行")
	}
	vals := rr.Values()
	if len(vals) != 1 || len(vals[0]) != 4 {
		_, _ = rr.Close()
		return fmt.Errorf("返回列长度异常：%d", len(vals))
	}
	got := int32(binary.BigEndian.Uint32(vals[0]))
	if _, err := rr.Close(); err != nil {
		return fmt.Errorf("关闭 ResultReader 失败：%w", err)
	}
	if got != wantValue {
		return fmt.Errorf("返回值不符：%d", got)
	}
	return nil
}

func readPipelineSync(pipeline *pgconn.Pipeline) error {
	syncRes, err := pipeline.GetResults()
	if err != nil {
		return fmt.Errorf("等待 PipelineSync 失败：%w", err)
	}
	if _, ok := syncRes.(*pgconn.PipelineSync); !ok {
		return fmt.Errorf("期望 PipelineSync，实际 %T", syncRes)
	}
	return nil
}

// readSinglePipelineResult 从 pgconn.Pipeline 读取一条带独立 Sync 的点查结果并校验值。
func readSinglePipelineResult(pipeline *pgconn.Pipeline) error {
	if err := readPipelineRowResult(pipeline); err != nil {
		return err
	}
	return readPipelineSync(pipeline)
}

type laneRecorder struct {
	direct  *latency
	shard   *sharedLatency
	samples sampleBuffer
}

func (r *laneRecorder) enabled() bool {
	return r != nil && (r.direct != nil || r.shard != nil)
}

func (r *laneRecorder) record(d time.Duration) {
	if r.direct != nil {
		r.direct.record(d)
	} else if r.shard != nil {
		r.samples.record(d, r.shard)
	}
}

func (r *laneRecorder) flush() {
	if r != nil && r.shard != nil {
		r.samples.flush(r.shard)
	}
}

type writeParamBuf struct {
	deltaBal [8]byte
	deltaVer [4]byte
	id       [4]byte
	values   [3][]byte
}

func (b *writeParamBuf) queueWrite(pipeline *pgconn.Pipeline, sd *pgconn.StatementDescription, key int32) {
	binary.BigEndian.PutUint64(b.deltaBal[:], 1)
	binary.BigEndian.PutUint32(b.deltaVer[:], 1)
	binary.BigEndian.PutUint32(b.id[:], uint32(key))
	b.values[0] = b.deltaBal[:]
	b.values[1] = b.deltaVer[:]
	b.values[2] = b.id[:]
	pipeline.SendQueryStatement(sd, b.values[:], fixedWriteParamFormats, fixedWriteResultFmts)
}

func readPipelineCommandTag(pipeline *pgconn.Pipeline, expected string) error {
	res, err := pipeline.GetResults()
	if err != nil {
		return fmt.Errorf("读取事务阶段结果失败：%w", err)
	}
	rr, ok := res.(*pgconn.ResultReader)
	if !ok {
		return fmt.Errorf("期望 ResultReader，实际 %T", res)
	}
	tag, err := rr.Close()
	if err != nil {
		return fmt.Errorf("关闭事务阶段结果失败：%w", err)
	}
	if tag.String() != expected {
		return fmt.Errorf("事务命令标签不符：%s", tag.String())
	}
	return nil
}

func readPipelineWriteRow(pipeline *pgconn.Pipeline) error {
	res, err := pipeline.GetResults()
	if err != nil {
		return fmt.Errorf("读取流水线写更新结果失败：%w", err)
	}
	rr, ok := res.(*pgconn.ResultReader)
	if !ok {
		return fmt.Errorf("期望 ResultReader，实际 %T", res)
	}
	if !rr.NextRow() {
		_, closeErr := rr.Close()
		if closeErr != nil {
			return fmt.Errorf("写更新读取行失败：%w", closeErr)
		}
		return fmt.Errorf("写更新未返回行")
	}
	vals := rr.Values()
	if len(vals) != 2 || len(vals[0]) != 8 || len(vals[1]) != 4 {
		_, _ = rr.Close()
		return fmt.Errorf("写更新返回列长度异常")
	}
	bal := int64(binary.BigEndian.Uint64(vals[0]))
	ver := int32(binary.BigEndian.Uint32(vals[1]))
	if _, err := rr.Close(); err != nil {
		return fmt.Errorf("关闭写更新 ResultReader 失败：%w", err)
	}
	if ver <= 0 || bal != int64(ver) {
		return fmt.Errorf("更新返回值异常")
	}
	return nil
}

func writePipelinedOnce(ctx context.Context, conn *pgx.Conn, pipeline *pgconn.Pipeline, stmts preparedSet, params *writeParamBuf, key int32) error {
	pipeline.SendQueryStatement(stmts.begin, nil, nil, nil)
	params.queueWrite(pipeline, stmts.main, key)
	pipeline.SendQueryStatement(stmts.commit, nil, nil, nil)
	pipeline.SendPipelineSync()
	if err := pipeline.Flush(); err != nil {
		return fmt.Errorf("发送流水线事务失败：%w", err)
	}
	beginErr := readPipelineCommandTag(pipeline, "BEGIN")
	writeErr := readPipelineWriteRow(pipeline)
	commitErr := readPipelineCommandTag(pipeline, "COMMIT")
	syncErr := readPipelineSync(pipeline)
	firstErr := errors.Join(beginErr, writeErr, commitErr, syncErr)
	if firstErr != nil {
		if conn.PgConn().TxStatus() != 'I' {
			_ = pipeline.Close()
			_, _ = conn.Exec(ctx, "ROLLBACK")
		}
		return firstErr
	}
	return nil
}

func runLane(
	ctx context.Context,
	cfg runConfig,
	conn *pgx.Conn,
	stmts preparedSet,
	laneID int,
	totalLanes int,
	writeRows int,
	copyInPayload []byte,
	copyOutRows int,
	deadline time.Time,
	hardDeadline time.Time,
	quota laneQuota,
	rec *laneRecorder,
	starts []time.Time,
) (uint64, uint64, error) {
	stmtDesc := stmts.main
	measure := rec.enabled()
	var completed, payloadBytes uint64

	switch cfg.workload {
	case "write":
		if cfg.client == "pgx-tx-pipeline" {
			pipeline := conn.PgConn().StartPipeline(ctx)
			var params writeParamBuf
			start := time.Now()
			for {
				if !quota.shouldContinueAt(start, deadline, hardDeadline, completed) {
					break
				}
				key := writeKey(laneID, completed, totalLanes, writeRows)
				if err := writePipelinedOnce(ctx, conn, pipeline, stmts, &params, key); err != nil {
					_ = pipeline.Close()
					return completed, payloadBytes, err
				}
				completed++
				payloadBytes += 12
				finished := time.Now()
				if measure {
					rec.record(finished.Sub(start))
				}
				start = finished
			}
			if err := pipeline.Close(); err != nil {
				return completed, payloadBytes, fmt.Errorf("关闭事务流水线失败：%w", err)
			}
			return completed, payloadBytes, nil
		}
		start := time.Now()
		for {
			if !quota.shouldContinueAt(start, deadline, hardDeadline, completed) {
				break
			}
			key := writeKey(laneID, completed, totalLanes, writeRows)
			if err := writeOnce(ctx, conn, key); err != nil {
				return completed, payloadBytes, err
			}
			completed++
			payloadBytes += 12
			finished := time.Now()
			if measure {
				rec.record(finished.Sub(start))
			}
			start = finished
		}
	case "copy_in":
		expectedRows := int64(envInt("CPG_COPY_IN_ROWS", 1000))
		var reader bytes.Reader
		start := time.Now()
		for {
			if !quota.shouldContinueAt(start, deadline, hardDeadline, completed) {
				break
			}
			reader.Reset(copyInPayload)
			tag, err := conn.PgConn().CopyFrom(ctx, &reader, sqlCopyIn)
			if err != nil {
				return completed, payloadBytes, err
			}
			if tag.RowsAffected() != expectedRows {
				return completed, payloadBytes, fmt.Errorf("COPY IN 服务端确认行数不符")
			}
			completed += uint64(expectedRows)
			payloadBytes += uint64(len(copyInPayload))
			finished := time.Now()
			if measure {
				rec.record(finished.Sub(start))
			}
			start = finished
		}
	case "copy_out":
		sql := sqlCopyOut
		expectedBytes, err := copyOutBytes(copyOutRows)
		if err != nil {
			return completed, payloadBytes, err
		}
		var directHist *latency
		if rec != nil {
			directHist = rec.direct
		}
		sink := countWriter{hist: directHist, measure: measure, lastTs: time.Now()}
		for {
			if !quota.shouldContinueAt(sink.lastTs, deadline, hardDeadline, completed) {
				break
			}
			sink.n = 0
			sink.frames = 0
			_, err := conn.PgConn().CopyTo(ctx, &sink, sql)
			if err != nil {
				return completed, payloadBytes, err
			}
			if !measure {
				sink.lastTs = time.Now()
			}
			if uint64(sink.n) != expectedBytes || sink.frames != uint64(copyOutRows) {
				return completed, payloadBytes, fmt.Errorf("COPY OUT 数据帧数量与请求行数不符")
			}
			completed += sink.frames
			payloadBytes += uint64(sink.n)
		}
	default:
		if cfg.inflight == 1 {
			pipeline := conn.PgConn().StartPipeline(ctx)
			var params readParamBuf
			start := time.Now()
			for {
				if !quota.shouldContinueAt(start, deadline, hardDeadline, completed) {
					break
				}
				params.queueRead(pipeline, stmtDesc, wantValue)
				pipeline.SendPipelineSync()
				if err := pipeline.Flush(); err != nil {
					_ = pipeline.Close()
					return completed, payloadBytes, fmt.Errorf("发送查询失败：%w", err)
				}
				if err := readPipelineRowResult(pipeline); err != nil {
					_ = pipeline.Close()
					return completed, payloadBytes, err
				}
				if err := readPipelineSync(pipeline); err != nil {
					_ = pipeline.Close()
					return completed, payloadBytes, err
				}
				completed++
				payloadBytes += 4
				finished := time.Now()
				if measure {
					rec.record(finished.Sub(start))
				}
				start = finished
			}
			if err := pipeline.Close(); err != nil {
				return completed, payloadBytes, fmt.Errorf("关闭流水线失败：%w", err)
			}
			return completed, payloadBytes, nil
		}

		// pgx-batch：高层 pgx.Batch 显式单 Sync 批处理（复用预分配 QueuedQueries 切片）。
		if cfg.client == "pgx-batch" {
			batch := &pgx.Batch{QueuedQueries: make([]*pgx.QueuedQuery, 0, cfg.inflight)}
			for {
				firstTs := time.Now()
				if !quota.shouldContinueAt(firstTs, deadline, hardDeadline, completed) {
					break
				}
				batch.QueuedQueries = batch.QueuedQueries[:0]
				for j := range cfg.inflight {
					if measure {
						if j == 0 {
							starts[0] = firstTs
						} else {
							starts[j] = time.Now()
						}
					}
					batch.Queue("bench_read", wantValue)
				}
				results := conn.SendBatch(ctx, batch)
				var failure error
				for slot := range cfg.inflight {
					var out int32
					if err := results.QueryRow().Scan(&out); err != nil {
						failure = fmt.Errorf("查询失败：%w", err)
						break
					}
					if out != wantValue {
						failure = fmt.Errorf("返回值不符：%d", out)
						break
					}
					completed++
					payloadBytes += 4
					if measure {
						rec.record(time.Since(starts[slot]))
					}
				}
				closeErr := results.Close()
				if failure != nil {
					return completed, payloadBytes, failure
				}
				if closeErr != nil {
					return completed, payloadBytes, fmt.Errorf("结束批次失败：%w", closeErr)
				}
			}
			return completed, payloadBytes, nil
		}

		// pgx-group：底层 pgconn.Pipeline 显式单 Sync 持续分组批处理，与 compio-group（SyncMode::GroupStream）同抽象层对等。
		if cfg.client == "pgx-group" {
			pipeline := conn.PgConn().StartPipeline(ctx)
			var params readParamBuf
			for {
				firstTs := time.Now()
				if !quota.shouldContinueAt(firstTs, deadline, hardDeadline, completed) {
					break
				}
				for j := range cfg.inflight {
					if measure {
						if j == 0 {
							starts[0] = firstTs
						} else {
							starts[j] = time.Now()
						}
					}
					params.queueRead(pipeline, stmtDesc, wantValue)
				}
				pipeline.SendPipelineSync()
				if err := pipeline.Flush(); err != nil {
					_ = pipeline.Close()
					return completed, payloadBytes, fmt.Errorf("组批发送失败：%w", err)
				}
				for slot := range cfg.inflight {
					if err := readPipelineRowResult(pipeline); err != nil {
						_ = pipeline.Close()
						return completed, payloadBytes, err
					}
					completed++
					payloadBytes += 4
					if measure {
						rec.record(time.Since(starts[slot]))
					}
				}
				if err := readPipelineSync(pipeline); err != nil {
					_ = pipeline.Close()
					return completed, payloadBytes, err
				}
			}
			if err := pipeline.Close(); err != nil {
				return completed, payloadBytes, fmt.Errorf("关闭组批流水线失败：%w", err)
			}
			return completed, payloadBytes, nil
		}

		// 连续滑动窗口为每条语句独立发送 Sync，并按成员记录从提交到结果交付的延迟。
		var sendSlot, receiveSlot int
		flushStride := pipelineFlushStride(cfg.inflight)

		pipeline := conn.PgConn().StartPipeline(ctx)
		var params readParamBuf
		var admitted uint64
		inFlight := 0
		unsent := 0
		allowed := true

		refill := func(reuseNow time.Time) error {
			for inFlight < cfg.inflight && allowed {
				checkQuota := (admitted & pipelineDeadlineMask) == 0
				var ts time.Time
				if !reuseNow.IsZero() {
					ts = reuseNow
					reuseNow = time.Time{}
				} else if measure || checkQuota {
					ts = time.Now()
				}
				if checkQuota {
					allowed = quota.shouldContinueAt(ts, deadline, hardDeadline, admitted)
					if !allowed {
						break
					}
				}
				if measure {
					starts[sendSlot] = ts
					sendSlot = nextSlot(sendSlot, len(starts))
				}
				params.queueRead(pipeline, stmtDesc, wantValue)
				pipeline.SendPipelineSync()
				admitted++
				inFlight++
				unsent++
			}
			if unsent > 0 && (unsent >= flushStride || !allowed || inFlight == unsent) {
				if err := pipeline.Flush(); err != nil {
					return fmt.Errorf("流水线发送失败：%w", err)
				}
				unsent = 0
			}
			return nil
		}

		if err := refill(time.Time{}); err != nil {
			_ = pipeline.Close()
			return completed, payloadBytes, err
		}
		for inFlight > 0 {
			if err := readSinglePipelineResult(pipeline); err != nil {
				_ = pipeline.Close()
				return completed, payloadBytes, err
			}
			inFlight--
			completed++
			payloadBytes += 4
			var finished time.Time
			if measure {
				finished = time.Now()
				rec.record(finished.Sub(starts[receiveSlot]))
				receiveSlot = nextSlot(receiveSlot, len(starts))
			}
			if err := refill(finished); err != nil {
				_ = pipeline.Close()
				return completed, payloadBytes, err
			}
		}
		if err := pipeline.Close(); err != nil {
			return completed, payloadBytes, fmt.Errorf("关闭流水线失败：%w", err)
		}
	}
	return completed, payloadBytes, nil
}

type countWriter struct {
	n       int64
	frames  uint64
	lastTs  time.Time
	hist    *latency
	measure bool
}

func (w *countWriter) Write(p []byte) (int, error) {
	if len(p) == 0 || p[len(p)-1] != '\n' {
		return 0, fmt.Errorf("COPY OUT 行缺少换行")
	}
	w.n += int64(len(p))
	w.frames++
	if w.measure && w.hist != nil {
		now := time.Now()
		w.hist.record(now.Sub(w.lastTs))
		w.lastTs = now
	}
	return len(p), nil
}

var _ io.Writer = (*countWriter)(nil)

// 一个子进程只计量一项配置，任一 lane 失败即停止继续入队。
var admissionStopped atomic.Bool

// sharedQuota 跨连接/跨协程共享批量原子样本配额，消除静态均分造成的快连接早退与长尾拖尾。
type sharedQuota struct {
	target  uint64
	chunk   uint64
	exact   bool
	counter atomic.Uint64
}

func newSharedQuota(target uint64, exact bool) *sharedQuota {
	chunk := uint64(1)
	if !exact && target > 0 {
		chunk = target / 4096
		if chunk < 1 {
			chunk = 1
		} else if chunk > 512 {
			chunk = 512
		}
	}
	q := &sharedQuota{
		target: target,
		chunk:  chunk,
		exact:  exact,
	}
	if exact {
		q.counter.Store(target)
	}
	return q
}

func (q *sharedQuota) lane() laneQuota {
	return laneQuota{shared: q}
}

func (q *sharedQuota) claimExactOne() bool {
	for {
		cur := q.counter.Load()
		if cur == 0 {
			return false
		}
		if q.counter.CompareAndSwap(cur, cur-1) {
			return true
		}
	}
}

type laneQuota struct {
	shared       *sharedQuota
	lastReported uint64
}

func warmupQuota() laneQuota {
	return laneQuota{}
}

func (l *laneQuota) shouldContinue(deadline, hardDeadline time.Time, completed uint64) bool {
	return l.shouldContinueAt(time.Now(), deadline, hardDeadline, completed)
}

func (l *laneQuota) shouldContinueAt(now, deadline, hardDeadline time.Time, completed uint64) bool {
	if !now.Before(hardDeadline) || admissionStopped.Load() {
		return false
	}
	q := l.shared
	if q == nil || q.target == 0 {
		return now.Before(deadline)
	}
	if q.exact {
		return q.claimExactOne()
	}
	var delta uint64
	if completed > l.lastReported {
		delta = completed - l.lastReported
	}
	if delta >= q.chunk {
		l.lastReported = completed
		global := q.counter.Add(delta)
		if now.Before(deadline) {
			return true
		}
		return global < q.target
	}
	if now.Before(deadline) {
		return true
	}
	global := q.counter.Load()
	if global >= q.target {
		return false
	}
	if delta > 0 && global <= ^uint64(0)-delta && global+delta >= q.target {
		l.lastReported = completed
		updated := q.counter.Add(delta)
		return updated < q.target
	}
	return true
}

func writeKey(laneID int, iter uint64, totalLanes, rows int) int32 {
	lanes := maxInt(totalLanes, 1)
	r := maxInt(rows, lanes)
	buckets := uint64(maxInt(r/lanes, 1))
	slot := laneID + int(iter%buckets)*lanes
	return int32((slot % r) + 1)
}

func copyOutBytes(rows int) (uint64, error) {
	count := uint64(rows)
	if count > ^uint64(0)/73 {
		return 0, fmt.Errorf("COPY 载荷计数溢出")
	}
	result := 73 * count
	for power := uint64(10); power <= count; power *= 10 {
		next, carry := bits.Add64(result, count-power+1, 0)
		if carry != 0 {
			return 0, fmt.Errorf("COPY 载荷计数溢出")
		}
		result = next
		if power > ^uint64(0)/10 {
			break
		}
	}
	return result, nil
}

func buildCopyInPayload(rows int) []byte {
	pad := strings.Repeat("x", 64)
	var b bytes.Buffer
	b.Grow(rows * 74)
	for i := range rows {
		id := (i % 100000) + 1
		b.WriteString(strconv.Itoa(id))
		b.WriteString("\tbench\t")
		b.WriteString(pad)
		b.WriteByte('\n')
	}
	return b.Bytes()
}

func subSat(after, before uint64) uint64 {
	if after >= before {
		return after - before
	}
	return 0
}

func emitCSV(cfg runConfig, completed, payloadBytes uint64, merged *latency, before, after processSample, started, finished time.Time) {
	expectedSamples := completed
	if cfg.workload == "copy_in" {
		batchRows := uint64(envInt("CPG_COPY_IN_ROWS", 1000))
		if batchRows == 0 || completed%batchRows != 0 {
			fail("测量窗口或完成计数无效", fmt.Errorf("COPY IN 完成行数须为每批行数的整数倍"))
		}
		expectedSamples = completed / batchRows
	}
	if admissionStopped.Load() || finished.Sub(started) <= 0 || completed == 0 || merged.total != expectedSamples || completed < cfg.minSamples {
		fail("测量窗口或完成计数无效", fmt.Errorf("直方图计数与有效样本数必须一致并达到门槛"))
	}
	if cfg.histogramPath != "" {
		if finished.Sub(started) > time.Duration(cfg.maxSeconds)*time.Second {
			fail("COPY IN 分段超时", fmt.Errorf("测量窗口超过硬截止"))
		}
		if completed != cfg.minSamples {
			fail("分段计数不符", fmt.Errorf("实际完成数、直方图与配额必须一致"))
		}
		if err := writeSegment(cfg.histogramPath, merged); err != nil {
			fail("无法写入分段直方图", err)
		}
	}
	windowSeconds := finished.Sub(started).Seconds()
	var rate, cores, us, rxPer, txPer float64
	if windowSeconds > 0 {
		rate = float64(completed) / windowSeconds
		cores = (after.cpuSeconds - before.cpuSeconds) / windowSeconds
		if cores < 0 {
			cores = 0
		}
	}
	if completed > 0 {
		cpuSec := after.cpuSeconds - before.cpuSeconds
		if cpuSec < 0 {
			cpuSec = 0
		}
		us = cpuSec * 1e6 / float64(completed)
		rxPer = float64(subSat(after.rxBytes, before.rxBytes)) / float64(completed)
		txPer = float64(subSat(after.txBytes, before.txBytes)) / float64(completed)
	}
	p := merged.percentiles()
	userCpu := after.userCpuSeconds - before.userCpuSeconds
	if userCpu < 0 {
		userCpu = 0
	}
	sysCpu := after.sysCpuSeconds - before.sysCpuSeconds
	if sysCpu < 0 {
		sysCpu = 0
	}
	if _, err := fmt.Println(csvHeader); err != nil {
		fail("写入 CSV 结果失败", err)
	}
	if _, err := fmt.Printf(
		"%s,%s,%d,%d,%d,%d,%d,%d,%.2f,%.1f,%.1f,%.2f,%.3f,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%.4f,%.4f,%d,%d,%d,%d,%d,%d,%d,%d\n",
		cfg.workload, cfg.client, cfg.connections, cfg.inflight, cfg.concurrency, cfg.workers,
		completed, payloadBytes, rate, rxPer, txPer, cores, us,
		p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7], p[8],
		merged.max, merged.mean(),
		after.rssKib,
		subSat(after.voluntary, before.voluntary),
		subSat(after.involuntary, before.involuntary),
		userCpu, sysCpu,
		subSat(after.syscr, before.syscr),
		subSat(after.syscw, before.syscw),
		subSat(after.allocCount, before.allocCount),
		subSat(after.allocBytes, before.allocBytes),
		started.UnixMilli(), finished.UnixMilli(), merged.total, finished.Sub(started).Nanoseconds(),
	); err != nil {
		fail("写入 CSV 结果失败", err)
	}
}

type latency struct {
	buckets [bucketCount]uint64
	exact   tailHeap
	total   uint64
	max     uint64
	// 128 位无符号累加和，防止百亿级高延迟样本下 uint64 溢出，与 Rust u128 保持同构。
	sumHi uint64
	sumLo uint64
}

func newLatency() *latency {
	return &latency{exact: make(tailHeap, 0, exactTail)}
}

func (histogram *latency) record(duration time.Duration) {
	nanos := duration.Nanoseconds()
	if nanos < 0 {
		nanos = 0
	}
	value := uint64(nanos)
	histogram.total++
	lo, carry := bits.Add64(histogram.sumLo, value, 0)
	histogram.sumLo = lo
	histogram.sumHi += carry
	if value > histogram.max {
		histogram.max = value
	}
	histogram.buckets[bucketIndex(value)]++
	histogram.recordTail(value)
}

func (histogram *latency) recordTail(value uint64) {
	if histogram.exact.Len() < exactTail {
		histogram.exact = append(histogram.exact, value)
		heap.Fix(&histogram.exact, histogram.exact.Len()-1)
		return
	}
	if smallest := histogram.exact[0]; value > smallest {
		histogram.exact[0] = value
		heap.Fix(&histogram.exact, 0)
	}
}

func (histogram *latency) merge(other *latency) {
	if other == nil {
		return
	}
	histogram.total += other.total
	lo, carry := bits.Add64(histogram.sumLo, other.sumLo, 0)
	histogram.sumLo = lo
	histogram.sumHi += other.sumHi + carry
	if other.max > histogram.max {
		histogram.max = other.max
	}
	for index := range histogram.buckets {
		histogram.buckets[index] += other.buckets[index]
	}
	for _, value := range other.exact {
		histogram.recordTail(value)
	}
}

func (histogram *latency) mean() uint64 {
	if histogram.total == 0 {
		return 0
	}
	if histogram.sumHi >= histogram.total {
		return ^uint64(0)
	}
	q, _ := bits.Div64(histogram.sumHi, histogram.sumLo, histogram.total)
	return q
}

func (histogram *latency) percentiles() [9]uint64 {
	var output [9]uint64
	if histogram.total == 0 {
		return output
	}
	exact := make([]uint64, 0, len(histogram.exact))
	for _, value := range histogram.exact {
		exact = append(exact, value)
	}
	sort.Slice(exact, func(left, right int) bool { return exact[left] < exact[right] })
	tailStart := histogram.total - uint64(len(exact))
	for slot, definition := range percentileDefinitions {
		hi, lo := bits.Mul64(histogram.total, definition[0])
		lo, borrow := bits.Sub64(lo, 1, 0)
		rank, _ := bits.Div64(hi-borrow, lo, definition[1])
		if rank >= tailStart {
			output[slot] = exact[rank-tailStart]
		} else {
			bucket := rankBucket(&histogram.buckets, rank)
			upper := bucketUpper(bucket)
			if bucket == bucketCount-1 {
				upper = histogram.max
			}
			output[slot] = min(upper, exact[0])
		}
	}
	return output
}

func bucketIndex(nanos uint64) int {
	if nanos < bucketsPerStage {
		return int(nanos)
	}
	stage := 0
	width := uint64(8)
	base := uint64(bucketsPerStage)
	for stage+1 < stages {
		span := width * bucketsPerStage
		if nanos < base+span {
			return (stage+1)*bucketsPerStage + int((nanos-base)/width)
		}
		base += span
		width *= 8
		stage++
	}
	return bucketCount - 1
}

func bucketUpper(index int) uint64 {
	if index < bucketsPerStage {
		return uint64(index)
	}
	stage := uint64(index/bucketsPerStage - 1)
	offset := uint64(index % bucketsPerStage)
	width := uint64(8)
	base := uint64(bucketsPerStage)
	for step := uint64(0); step < stage; step++ {
		base += width * bucketsPerStage
		width *= 8
	}
	return base + (offset+1)*width
}

func rankBucket(buckets *[bucketCount]uint64, rank uint64) int {
	var accumulated uint64
	for index, count := range buckets {
		accumulated += count
		if rank < accumulated {
			return index
		}
	}
	return bucketCount - 1
}

type tailHeap []uint64

func (values tailHeap) Len() int           { return len(values) }
func (values tailHeap) Less(i, j int) bool { return values[i] < values[j] }
func (values tailHeap) Swap(i, j int)      { values[i], values[j] = values[j], values[i] }
func (values *tailHeap) Push(value any)    { *values = append(*values, value.(uint64)) }
func (values *tailHeap) Pop() any {
	old := *values
	last := len(old) - 1
	value := old[last]
	*values = old[:last]
	return value
}

type processSample struct {
	cpuSeconds     float64
	userCpuSeconds float64
	sysCpuSeconds  float64
	rssKib         uint64
	voluntary      uint64
	involuntary    uint64
	syscr          uint64
	syscw          uint64
	allocCount     uint64
	allocBytes     uint64
	rxBytes        uint64
	txBytes        uint64
}

// 开始时最后读堆计数，结束时最先读，剔除 /proc 枚举和格式化的临时分配。
func beginProcessSample(interfaceName string) processSample {
	sample := sampleProcess(interfaceName)
	sample.allocCount, sample.allocBytes = heapTotals()
	return sample
}

func endProcessSample(interfaceName string) processSample {
	count, bytes := heapTotals()
	sample := sampleProcess(interfaceName)
	sample.allocCount, sample.allocBytes = count, bytes
	return sample
}

func heapTotals() (uint64, uint64) {
	// 使用无 STW 的 runtime/metrics 计数器，与 heapSampler 口径一致且避免 ReadMemStats 全局暂停。
	samples := [3]metrics.Sample{
		{Name: "/gc/heap/allocs:objects"},
		{Name: "/gc/heap/tiny/allocs:objects"},
		{Name: "/gc/heap/allocs:bytes"},
	}
	metrics.Read(samples[:])
	return samples[0].Value.Uint64() + samples[1].Value.Uint64(), samples[2].Value.Uint64()
}

func sampleProcess(interfaceName string) processSample {
	sample := processSample{}
	if status, err := os.ReadFile("/proc/self/status"); err == nil {
		scanner := bufio.NewScanner(strings.NewReader(string(status)))
		for scanner.Scan() {
			line := scanner.Text()
			if strings.HasPrefix(line, "VmHWM:") {
				sample.rssKib = fieldsValue(line, 1)
				break
			}
		}
	}
	if ioRaw, err := os.ReadFile("/proc/self/io"); err == nil {
		scanner := bufio.NewScanner(strings.NewReader(string(ioRaw)))
		for scanner.Scan() {
			line := scanner.Text()
			switch {
			case strings.HasPrefix(line, "syscr:"):
				sample.syscr = fieldsValue(line, 1)
			case strings.HasPrefix(line, "syscw:"):
				sample.syscw = fieldsValue(line, 1)
			}
		}
	}
	if entries, err := os.ReadDir("/proc/self/task"); err == nil {
		for _, entry := range entries {
			status, err := os.ReadFile("/proc/self/task/" + entry.Name() + "/status")
			if err != nil {
				continue
			}
			scanner := bufio.NewScanner(strings.NewReader(string(status)))
			for scanner.Scan() {
				line := scanner.Text()
				switch {
				case strings.HasPrefix(line, "voluntary_ctxt_switches:"):
					sample.voluntary += fieldsValue(line, 1)
				case strings.HasPrefix(line, "nonvoluntary_ctxt_switches:"):
					sample.involuntary += fieldsValue(line, 1)
				}
			}
		}
	}
	if stat, err := os.ReadFile("/proc/self/stat"); err == nil {
		text := string(stat)
		if closeIdx := strings.LastIndexByte(text, ')'); closeIdx >= 0 {
			fields := strings.Fields(text[closeIdx+1:])
			if len(fields) > 12 {
				utime, _ := strconv.ParseFloat(fields[11], 64)
				stime, _ := strconv.ParseFloat(fields[12], 64)
				ticks := float64(envInt("CPG_CLK_TCK", 100))
				sample.userCpuSeconds = utime / ticks
				sample.sysCpuSeconds = stime / ticks
				sample.cpuSeconds = (utime + stime) / ticks
			}
		}
	}
	if interfaceName != "" && interfaceName != "unix" {
		if dev, err := os.ReadFile("/proc/net/dev"); err == nil {
			lines := strings.Split(string(dev), "\n")
			if len(lines) > 2 {
				for _, line := range lines[2:] {
					name, rest, ok := strings.Cut(line, ":")
					if !ok || strings.TrimSpace(name) != interfaceName {
						continue
					}
					fields := strings.Fields(rest)
					if len(fields) > 8 {
						sample.rxBytes, _ = strconv.ParseUint(fields[0], 10, 64)
						sample.txBytes, _ = strconv.ParseUint(fields[8], 10, 64)
					}
				}
			}
		}
	}
	return sample
}

func fieldsValue(line string, index int) uint64 {
	fields := strings.Fields(line)
	if len(fields) <= index {
		return 0
	}
	value, _ := strconv.ParseUint(fields[index], 10, 64)
	return value
}

func defaultInterface() string {
	if iface, ok := os.LookupEnv("CPG_INTERFACE"); ok {
		return iface
	}
	route, err := os.ReadFile("/proc/net/route")
	if err == nil {
		lines := strings.Split(string(route), "\n")
		if len(lines) > 1 {
			for _, line := range lines[1:] {
				fields := strings.Fields(line)
				if len(fields) > 1 && fields[1] == "00000000" {
					return fields[0]
				}
			}
		}
	}
	if runtime.GOOS == "linux" {
		return "eth0"
	}
	return ""
}

func mustInt(text, label string) int {
	value, err := strconv.Atoi(text)
	if err != nil {
		fmt.Fprintf(os.Stderr, "参数 %s 须为有效整数\n", label)
		os.Exit(2)
	}
	return value
}

func envInt(name string, fallback int) int {
	value, err := strconv.Atoi(os.Getenv(name))
	if err != nil || value <= 0 {
		return fallback
	}
	return value
}

func envUint64(name string, fallback uint64) uint64 {
	value, err := strconv.ParseUint(os.Getenv(name), 10, 64)
	if err != nil {
		return fallback
	}
	return value
}

func envString(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// 半窗即批量刷出，最多聚合 32 条，另在已发送请求即将耗尽时提前刷出。
func pipelineFlushStride(depth int) int { return maxInt(1, minInt(depth/2, 32)) }

func nextSlot(index, capacity int) int {
	index++
	if index == capacity {
		return 0
	}
	return index
}

func failArgs(message string) {
	fmt.Fprintln(os.Stderr, message)
	os.Exit(2)
}

func fail(action string, err error) {
	// 驱动错误可能包含端点、角色名和服务端返回的字段，只输出操作和可核对的错误类别。
	var pgError *pgconn.PgError
	var netError net.Error
	switch {
	case errors.As(err, &pgError):
		fmt.Fprintln(os.Stderr, action+"（数据库拒绝请求）")
	case errors.Is(err, context.DeadlineExceeded):
		fmt.Fprintln(os.Stderr, action+"（操作超时）")
	case errors.As(err, &netError):
		fmt.Fprintln(os.Stderr, action+"（网络错误）")
	default:
		fmt.Fprintln(os.Stderr, action)
	}
	os.Exit(1)
}
