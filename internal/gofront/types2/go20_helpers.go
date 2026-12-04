package types2

import (
	"go/constant"
	"sync/atomic"
)

func go20MaxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func go20ClearMap[M ~map[K]V, K comparable, V any](m M) {
	for k := range m {
		delete(m, k)
	}
}

func go20ConstantStringLen(x constant.Value) int64 {
	return int64(len(constant.StringVal(x)))
}

func go20AtomicOrUint32(addr *uint32, mask uint32) uint32 {
	for {
		old := atomic.LoadUint32(addr)
		if atomic.CompareAndSwapUint32(addr, old, old|mask) {
			return old
		}
	}
}
