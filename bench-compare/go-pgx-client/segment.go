// 分段 COPY IN 将同轮可归并的原始计数写入独占文件。
package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"slices"
)

func writeSegment(path string, h *latency) (err error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	var raw [16]byte
	binary.BigEndian.PutUint64(raw[:8], h.sumHi)
	binary.BigEndian.PutUint64(raw[8:], h.sumLo)
	tail := slices.Clone([]uint64(h.exact))
	slices.Sort(tail)
	return json.NewEncoder(f).Encode(struct {
		Total   uint64   `json:"total"`
		Max     uint64   `json:"max"`
		Sum     string   `json:"sum"`
		Buckets []uint64 `json:"buckets"`
		Tail    []uint64 `json:"tail"`
	}{h.total, h.max, new(big.Int).SetBytes(raw[:]).String(), h.buckets[:], tail})
}
