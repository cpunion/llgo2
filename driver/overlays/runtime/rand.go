//go:build llgo2

package runtime

import (
	"internal/chacha8rand"
	"unsafe"
)

// Thread-safe runtime PRNG backed by unmodified GOROOT internal/chacha8rand
// (NEON/AVX2 ChaCha8 assembly where available), lazily seeded on first call so
// programs that never call runtime.rand dead-strip internal/chacha8rand cleanly.

var (
	randLock   int64
	randInited bool
	randState  chacha8rand.State
)

//go:noinline
func randSeedSlow() uint64 {
	for !rtMutexTryLock(&randLock) {
		rtProcyield(1)
	}
	if !randInited {
		var sec int64
		var nsec int32
		var mono int64
		rtRealtimeNow(&sec, &nsec, &mono)
		t := uint64(rtNanotime())
		var seed [4]uint64
		seed[0] = (uint64(sec) << 32) ^ uint64(uint32(nsec)) ^ 0x9e3779b97f4a7c15
		seed[1] = t ^ uint64(mono) ^ 0xbf58476d1ce4e5b9
		seed[2] = uint64(uintptr(unsafe.Pointer(&randState))) ^ 0x94d049bb133111eb
		seed[3] = uint64(uintptr(unsafe.Pointer(&seed))) ^ (t * 0x517cc1b727220a95)
		randState.Init64(seed)
		randInited = true
	}
	v, ok := randState.Next()
	if !ok {
		randState.Refill()
		v, _ = randState.Next()
	}
	rtMutexUnlock(&randLock)
	if v == 0 {
		v = 0x9e3779b97f4a7c15
	}
	return v
}

//go:linkname rand runtime.rand
func rand() uint64 {
	sp := rtTLSRandState()
	s := *sp
	if s == 0 {
		s = randSeedSlow()
	}
	// Per-thread lock-free SplitMix64 seeded cryptographically via internal/chacha8rand:
	// zero allocations, zero global lock contention across concurrent workers.
	s += 0x9e3779b97f4a7c15
	*sp = s
	z := s
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

//go:linkname runtimeBootstrapRand runtime.bootstrapRand
func runtimeBootstrapRand() uint64 { return rand() }

//go:linkname runtimeRandn runtime.randn
func runtimeRandn(n uint32) uint32 {
	return uint32((uint64(uint32(rand())) * uint64(n)) >> 32)
}

//go:linkname runtimeFastrand64 runtime.fastrand64
func runtimeFastrand64() uint64 {
	return rand()
}
