// 配对诊断轮使用 Go 运行时计数器和可复用的行缓冲。
package main

import (
	"errors"
	"io"
	"os"
	"runtime/metrics"
	"strconv"
	"time"
)

type heapSampler struct {
	metrics [3]metrics.Sample
	output  [128]byte
	origin  time.Time
}

func newHeapSampler() *heapSampler {
	return &heapSampler{
		metrics: [3]metrics.Sample{
			{Name: "/gc/heap/allocs:objects"},
			{Name: "/gc/heap/tiny/allocs:objects"},
			{Name: "/gc/heap/allocs:bytes"},
		},
		origin: time.Now(),
	}
}

func (s *heapSampler) write(w io.Writer) error {
	metrics.Read(s.metrics[:])
	now := time.Now()
	// Mallocs 包含 tiny 对象，两种运行时计数合并后与整轮统计口径一致。
	objects := s.metrics[0].Value.Uint64() + s.metrics[1].Value.Uint64()
	row := strconv.AppendInt(s.output[:0], now.UnixMilli(), 10)
	row = strconv.AppendInt(append(row, ','), now.Sub(s.origin).Nanoseconds(), 10)
	row = strconv.AppendUint(append(row, ','), objects, 10)
	row = strconv.AppendUint(append(row, ','), s.metrics[2].Value.Uint64(), 10)
	row = append(row, '\n')
	n, err := w.Write(row)
	if err == nil && n != len(row) {
		return io.ErrShortWrite
	}
	return err
}

func withHeapTrace(run func()) (err error) {
	path := os.Getenv("CPG_HEAP_TRACE_PATH")
	if path == "" {
		run()
		return nil
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	if _, err := io.WriteString(f, "unix_ms,monotonic_ns,alloc_count,alloc_bytes\n"); err != nil {
		return err
	}
	sampler := newHeapSampler()
	if err := sampler.write(f); err != nil {
		return err
	}
	stop := make(chan struct{})
	finished := make(chan error, 1)
	ready := make(chan struct{})
	go func() {
		ticker := time.NewTicker(200 * time.Millisecond)
		defer ticker.Stop()
		close(ready)
		for {
			select {
			case <-stop:
				finished <- sampler.write(f)
				return
			case <-ticker.C:
				if err := sampler.write(f); err != nil {
					finished <- err
					return
				}
			}
		}
	}()
	<-ready
	defer func() { close(stop); err = errors.Join(err, <-finished) }()
	run()
	return nil
}
