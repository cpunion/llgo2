//go:build llgo2

package runtime

import "unsafe"

// Runtime hooks pushed to internal/runtime/atomic, sync/atomic, internal/sync, sync, internal/synctest.

//go:linkname internalAtomicCasPointer internal/runtime/atomic.casPointer
func internalAtomicCasPointer(ptr *unsafe.Pointer, old, new unsafe.Pointer) bool {
	return rtAtomicCASPtr(ptr, old, new)
}

//go:linkname internalAtomicStorePointer internal/runtime/atomic.storePointer
func internalAtomicStorePointer(ptr *unsafe.Pointer, new unsafe.Pointer) {
	rtAtomicStorePtr(ptr, new)
}

//go:linkname syncAtomicCompareAndSwapPointer sync/atomic.CompareAndSwapPointer
func syncAtomicCompareAndSwapPointer(addr *unsafe.Pointer, old, new unsafe.Pointer) bool {
	return rtAtomicCASPtr(addr, old, new)
}

//go:linkname syncAtomicStorePointer sync/atomic.StorePointer
func syncAtomicStorePointer(addr *unsafe.Pointer, val unsafe.Pointer) {
	rtAtomicStorePtr(addr, val)
}

//go:linkname syncAtomicSwapPointer sync/atomic.SwapPointer
func syncAtomicSwapPointer(addr *unsafe.Pointer, new unsafe.Pointer) unsafe.Pointer {
	return rtAtomicSwapPtr(addr, new)
}

//go:linkname syncAtomicProcPin sync/atomic.runtime_procPin
func syncAtomicProcPin() int { return rtProcPin() }

//go:linkname syncAtomicProcUnpin sync/atomic.runtime_procUnpin
func syncAtomicProcUnpin() { rtProcUnpin() }

//go:linkname internalSyncFatal internal/sync.fatal
func internalSyncFatal(s string) { panic(s) }

//go:linkname internalSyncThrow internal/sync.throw
func internalSyncThrow(s string) { panic(s) }

//go:linkname internalSyncSemacquireMutex internal/sync.runtime_SemacquireMutex
func internalSyncSemacquireMutex(s *uint32, lifo bool, skipframes int) { rtSemaAcquireEx(s, lifo) }

//go:linkname internalSyncSemrelease internal/sync.runtime_Semrelease
func internalSyncSemrelease(s *uint32, handoff bool, skipframes int) { rtSemaReleaseEx(s, handoff) }

//go:linkname internalSyncCanSpin internal/sync.runtime_canSpin
func internalSyncCanSpin(i int) bool { return rtCanSpin(i) }

//go:linkname internalSyncDoSpin internal/sync.runtime_doSpin
func internalSyncDoSpin() { rtProcyield(30) }

//go:linkname internalSyncNanotime internal/sync.runtime_nanotime
func internalSyncNanotime() int64 { return rtNanotime() }

//go:linkname syncFatal sync.fatal
func syncFatal(s string) { panic(s) }

//go:linkname syncSemacquireRWMutex sync.runtime_SemacquireRWMutex
func syncSemacquireRWMutex(s *uint32, lifo bool, skipframes int) { rtSemaAcquireEx(s, lifo) }

//go:linkname syncSemacquireRWMutexR sync.runtime_SemacquireRWMutexR
func syncSemacquireRWMutexR(s *uint32, lifo bool, skipframes int) { rtSemaAcquireEx(s, lifo) }

//go:linkname syncSemacquireWaitGroup sync.runtime_SemacquireWaitGroup
func syncSemacquireWaitGroup(s *uint32, synctestDurable bool) {
	if synctestDurable && rtSynctestCurBubble() != nil {
		rtSemaAcquireDurable(s)
		return
	}
	rtSemaAcquire(s)
}

//go:linkname syncSemrelease sync.runtime_Semrelease
func syncSemrelease(s *uint32, handoff bool, skipframes int) { rtSemaReleaseEx(s, handoff) }

//go:linkname syncNotifyListAdd sync.runtime_notifyListAdd
func syncNotifyListAdd(l unsafe.Pointer) uint32 { return rtNotifyAdd(l) }

//go:linkname syncNotifyListWait sync.runtime_notifyListWait
func syncNotifyListWait(l unsafe.Pointer, t uint32) { rtNotifyWait(l, t) }

//go:linkname syncNotifyListNotifyAll sync.runtime_notifyListNotifyAll
func syncNotifyListNotifyAll(l unsafe.Pointer) { rtNotifyAll(l) }

//go:linkname syncNotifyListNotifyOne sync.runtime_notifyListNotifyOne
func syncNotifyListNotifyOne(l unsafe.Pointer) { rtNotifyOne(l) }

//go:linkname syncNotifyListCheck sync.runtime_notifyListCheck
func syncNotifyListCheck(sz uintptr) {}

//go:linkname syncProcPin sync.runtime_procPin
func syncProcPin() int { return rtProcPin() }

//go:linkname syncProcUnpin sync.runtime_procUnpin
func syncProcUnpin() { rtProcUnpin() }

//go:linkname syncRegisterPoolCleanup sync.runtime_registerPoolCleanup
func syncRegisterPoolCleanup(f func()) {}
