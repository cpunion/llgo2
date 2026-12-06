//go:build llgo2

package runtime

import "unsafe"

// Go 1.22-1.24 sync & runtime/internal/atomic compatibility hooks.

//go:linkname syncSemacquireWaitGroup sync.runtime_SemacquireWaitGroup
func syncSemacquireWaitGroup(s *uint32) {
	rtSemaAcquire(s)
}

//go:linkname syncSemacquireMutexLegacy sync.runtime_SemacquireMutex
func syncSemacquireMutexLegacy(s *uint32, lifo bool, skipframes int) {
	rtSemaAcquireEx(s, lifo)
}

//go:linkname syncCanSpinLegacy sync.runtime_canSpin
func syncCanSpinLegacy(i int) bool { return rtCanSpin(i) }

//go:linkname syncDoSpinLegacy sync.runtime_doSpin
func syncDoSpinLegacy() { rtProcyield(30) }

//go:linkname syncNanotimeLegacy sync.runtime_nanotime
func syncNanotimeLegacy() int64 { return rtNanotime() }

//go:linkname syncThrowLegacy sync.throw
func syncThrowLegacy(s string) { panic(s) }

// Go 1.22 runtime/internal/atomic hooks (moved to internal/runtime/atomic in Go 1.23).
//go:linkname runtimeInternalAtomicCasPointer runtime/internal/atomic.casPointer
func runtimeInternalAtomicCasPointer(ptr *unsafe.Pointer, old, new unsafe.Pointer) bool {
	return rtAtomicCASPtr(ptr, old, new)
}

//go:linkname runtimeInternalAtomicStorePointer runtime/internal/atomic.storePointer
func runtimeInternalAtomicStorePointer(ptr *unsafe.Pointer, new unsafe.Pointer) {
	rtAtomicStorePtr(ptr, new)
}
