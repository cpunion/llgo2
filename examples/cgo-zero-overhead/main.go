package main

/*
#include <stdint.h>
#cgo noescape fast_hash_step
#cgo noescape sum_buf

__attribute__((noinline))
int64_t fast_hash_step(int64_t x) {
	return (x * 6364136223846793005LL + 1442695040888963407LL) >> 17;
}

__attribute__((noinline))
int64_t sum_buf(const int64_t* p, int n) {
	int64_t s = 0;
	for (int i = 0; i < n; i++) {
		s += p[i];
	}
	return s;
}
*/
import "C"

import (
	"fmt"
	"time"
)

// Tier-0: direct zero-wrapper C call (~1.5 ns/call, parity with clang -O2).
//
//llgo:nonblocking
//go:linkname fastHashNonBlocking C.fast_hash_step
func fastHashNonBlocking(x int64) int64

func main() {
	const N = 20_000_000

	// 1. Default safe import "C" (Tier-1: inline Per-M TLS + lazy sysmon Detach-M).
	t0 := time.Now()
	acc1 := int64(1)
	for i := 0; i < N; i++ {
		acc1 = int64(C.fast_hash_step(C.int64_t(acc1 ^ int64(i))))
	}
	dTier1 := time.Since(t0)

	// 2. Opt-in //llgo:nonblocking (Tier-0: zero wrapper overhead).
	t1 := time.Now()
	acc0 := int64(1)
	for i := 0; i < N; i++ {
		acc0 = fastHashNonBlocking(acc0 ^ int64(i))
	}
	dTier0 := time.Since(t1)

	// 3. #cgo noescape keeps the stack buffer on the stack with zero heap alloc.
	buf := [4]C.int64_t{10, 20, 30, 40}
	bufSum := int64(C.sum_buf(&buf[0], 4))

	if acc1 != acc0 || bufSum != 100 {
		panic("unexpected CGo result")
	}
	fmt.Printf("result=%d bufSum=%d\n", acc1, bufSum)
	fmt.Printf("Tier-1 default import \"C\": %v (%.2f ns/call)\n", dTier1, float64(dTier1.Nanoseconds())/float64(N))
	fmt.Printf("Tier-0 //llgo:nonblocking: %v (%.2f ns/call)\n", dTier0, float64(dTier0.Nanoseconds())/float64(N))
}
