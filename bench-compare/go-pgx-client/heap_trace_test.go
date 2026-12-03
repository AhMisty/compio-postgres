// 诊断采样必须重复使用已准备好的样本和数字格式化空间。
package main

import (
	"io"
	"testing"
)

func TestHeapTraceWritesWithoutAllocating(t *testing.T) {
	sampler := newHeapSampler()
	allocations := testing.AllocsPerRun(100, func() {
		if err := sampler.write(io.Discard); err != nil {
			t.Fatal(err)
		}
	})
	if allocations != 0 {
		t.Fatalf("每次采样触发了 %v 次分配", allocations)
	}
}
