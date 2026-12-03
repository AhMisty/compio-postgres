// 同一个适配器进程在预热与计时之间保留连接，通过专用套接字等待可见提交数核验。
package main

import (
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"sync/atomic"
	"time"
)

type writeWarmup struct {
	path    string
	commits atomic.Uint64
}

func (w *writeWarmup) record(n uint64) {
	if w != nil {
		if old := w.commits.Add(n) - n; old > math.MaxUint64-n {
			admissionStopped.Store(true)
		}
	}
}

func (w *writeWarmup) synchronize() error {
	if w == nil {
		return nil
	}
	c, err := net.DialTimeout("unix", w.path, 180*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	if err := c.SetDeadline(time.Now().Add(180 * time.Second)); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(c, "%d\n", w.commits.Load()); err != nil {
		return err
	}
	var ack [3]byte
	if _, err := io.ReadFull(c, ack[:]); err != nil {
		return err
	}
	if string(ack[:]) != "GO\n" {
		return errors.New("预热基线未获确认")
	}
	return nil
}
