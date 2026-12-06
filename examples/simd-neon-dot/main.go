package main

import (
	"fmt"
	"simd/archsimd"
	"time"
)

// dotSIMDSafe computes a 4x-unrolled Float32x4 FMA dot product over plain Go
// slices with zero unsafe. Under llgo2 -O 2, MIR slice-BCE eliminates every
// panic_bounds check inside the loop and LLVM 22 emits a tight 11-instruction
// NEON/AVX2 FMA loop.
//
//go:noinline
func dotSIMDSafe(a, b []float32) float32 {
	if len(b) < len(a) {
		return 0
	}
	var acc0, acc1, acc2, acc3 archsimd.Float32x4
	n := len(a)
	for i := 0; i+16 <= n; i += 16 {
		acc0 = archsimd.LoadFloat32x4(a[i:]).MulAdd(archsimd.LoadFloat32x4(b[i:]), acc0)
		acc1 = archsimd.LoadFloat32x4(a[i+4:]).MulAdd(archsimd.LoadFloat32x4(b[i+4:]), acc1)
		acc2 = archsimd.LoadFloat32x4(a[i+8:]).MulAdd(archsimd.LoadFloat32x4(b[i+8:]), acc2)
		acc3 = archsimd.LoadFloat32x4(a[i+12:]).MulAdd(archsimd.LoadFloat32x4(b[i+12:]), acc3)
	}
	sum := acc0.Add(acc1).Add(acc2.Add(acc3))
	return sum.GetElem(0) + sum.GetElem(1) + sum.GetElem(2) + sum.GetElem(3)
}

func main() {
	const n = 16384
	const iters = 10000
	a := make([]float32, n)
	b := make([]float32, n)
	for i := 0; i < n; i++ {
		a[i] = float32((i%17)+1) * 0.25
		b[i] = float32((i%13)+1) * 0.5
	}

	t0 := time.Now()
	var total float64
	for r := 0; r < iters; r++ {
		total += float64(dotSIMDSafe(a, b))
	}
	dt := time.Since(t0)
	fmt.Printf("dot_sum=%.0f iters=%d len=%d elapsed=%v\n", total, iters, n, dt)
}
