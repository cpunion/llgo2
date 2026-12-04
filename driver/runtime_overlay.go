package driver

import (
	"fmt"

	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/target"
)

// llgo2RuntimePackage returns llgo2's own minimal Go "runtime" package for the
// target, replacing cmd/compile's tightly-coupled GOROOT/src/runtime while
// allowing all other GOROOT stdlib packages (internal/bytealg, internal/cpu,
// internal/abi, internal/reflectlite, iter, errors, slices, sort, strconv,
// strings, bytes, unicode/utf8, math/bits, cmp, ...) to compile directly from
// unmodified GOROOT source + Plan 9 assembly (.s)!
func llgo2RuntimePackage(spec *target.Spec, goVer string) *PackageFiles {
	src := fmt.Sprintf(`package runtime

import "unsafe"

const (
	Compiler = "llgo2"
	GOOS     = %q
	GOARCH   = %q
)

//go:linkname gcCollect C.__llgo2_gc_collect
func gcCollect()

//go:linkname rtYield C.__llgo2_yield
func rtYield()

//go:linkname rtAlloc C.__llgo2_alloc_gc
func rtAlloc(size, ptrdata int64, bitmap uint64) unsafe.Pointer

//go:linkname rtMapLen C.__llgo2_map_len
func rtMapLen(m unsafe.Pointer) int64

//go:linkname rtMemmove C.__llgo2_memmove
func rtMemmove(dst, src unsafe.Pointer, size int64)

func GC() { gcCollect() }

func Gosched() { rtYield() }

func Goexit() { panic("runtime.Goexit") }

func GOMAXPROCS(n int) int {
	if n < 1 {
		return 1
	}
	return n
}

func NumCPU() int { return 1 }

func NumGoroutine() int { return 1 }

func KeepAlive(x any) {}

type Func struct {
	name string
}

func (f *Func) Name() string {
	if f == nil {
		return ""
	}
	return f.name
}

func Caller(skip int) (pc uintptr, file string, line int, ok bool) {
	return 0, "", 0, false
}

func FuncForPC(pc uintptr) *Func {
	return nil
}

type coro struct{}

//go:linkname newcoro runtime.newcoro
func newcoro(f func(*coro)) *coro {
	return &coro{}
}

//go:linkname coroswitch runtime.coroswitch
func coroswitch(c *coro) {}

// Runtime hooks pushed to internal/reflectlite.

//go:linkname reflectliteResolveNameOff internal/reflectlite.resolveNameOff
func reflectliteResolveNameOff(ptrInModule unsafe.Pointer, off int32) unsafe.Pointer {
	return nil
}

//go:linkname reflectliteResolveTypeOff internal/reflectlite.resolveTypeOff
func reflectliteResolveTypeOff(rtype unsafe.Pointer, off int32) unsafe.Pointer {
	return nil
}

//go:linkname reflectliteChanlen internal/reflectlite.chanlen
func reflectliteChanlen(p unsafe.Pointer) int {
	return 0
}

//go:linkname reflectliteMaplen internal/reflectlite.maplen
func reflectliteMaplen(p unsafe.Pointer) int {
	if p == nil {
		return 0
	}
	return int(rtMapLen(p))
}

//go:linkname reflectliteUnsafeNew internal/reflectlite.unsafe_New
func reflectliteUnsafeNew(t unsafe.Pointer) unsafe.Pointer {
	return rtAlloc(64, 0, 0)
}

//go:linkname reflectliteIfaceE2I internal/reflectlite.ifaceE2I
func reflectliteIfaceE2I(t unsafe.Pointer, src any, dst unsafe.Pointer) {}

//go:linkname reflectliteTypedmemmove internal/reflectlite.typedmemmove
func reflectliteTypedmemmove(t unsafe.Pointer, dst, src unsafe.Pointer) {
	rtMemmove(dst, src, 8)
}

// Runtime hooks pushed to runtime, internal/runtime/atomic, sync/atomic, internal/sync, sync, internal/synctest.

var randState uint64 = 0x9e3779b97f4a7c15

//go:linkname runtimeRand runtime.rand
func runtimeRand() uint64 {
	x := randState
	x ^= x << 13
	x ^= x >> 7
	x ^= x << 17
	randState = x
	return x
}

//go:linkname internalAtomicCasPointer internal/runtime/atomic.casPointer
func internalAtomicCasPointer(ptr *unsafe.Pointer, old, new unsafe.Pointer) bool {
	if *ptr == old {
		*ptr = new
		return true
	}
	return false
}

//go:linkname internalAtomicStorePointer internal/runtime/atomic.storePointer
func internalAtomicStorePointer(ptr *unsafe.Pointer, new unsafe.Pointer) {
	*ptr = new
}

//go:linkname syncAtomicCompareAndSwapPointer sync/atomic.CompareAndSwapPointer
func syncAtomicCompareAndSwapPointer(addr *unsafe.Pointer, old, new unsafe.Pointer) bool {
	if *addr == old {
		*addr = new
		return true
	}
	return false
}

//go:linkname syncAtomicStorePointer sync/atomic.StorePointer
func syncAtomicStorePointer(addr *unsafe.Pointer, val unsafe.Pointer) {
	*addr = val
}

//go:linkname syncAtomicSwapPointer sync/atomic.SwapPointer
func syncAtomicSwapPointer(addr *unsafe.Pointer, new unsafe.Pointer) unsafe.Pointer {
	old := *addr
	*addr = new
	return old
}

//go:linkname syncAtomicProcPin sync/atomic.runtime_procPin
func syncAtomicProcPin() int { return 0 }

//go:linkname syncAtomicProcUnpin sync/atomic.runtime_procUnpin
func syncAtomicProcUnpin() {}

//go:linkname internalSyncFatal internal/sync.fatal
func internalSyncFatal(s string) { panic(s) }

//go:linkname internalSyncThrow internal/sync.throw
func internalSyncThrow(s string) { panic(s) }

//go:linkname internalSyncSemacquireMutex internal/sync.runtime_SemacquireMutex
func internalSyncSemacquireMutex(s *uint32, lifo bool, skipframes int) { rtYield() }

//go:linkname internalSyncSemrelease internal/sync.runtime_Semrelease
func internalSyncSemrelease(s *uint32, handoff bool, skipframes int) {}

//go:linkname internalSyncCanSpin internal/sync.runtime_canSpin
func internalSyncCanSpin(i int) bool { return false }

//go:linkname internalSyncDoSpin internal/sync.runtime_doSpin
func internalSyncDoSpin() { rtYield() }

//go:linkname internalSyncNanotime internal/sync.runtime_nanotime
func internalSyncNanotime() int64 { return 0 }

//go:linkname syncFatal sync.fatal
func syncFatal(s string) { panic(s) }

//go:linkname syncSemacquireRWMutex sync.runtime_SemacquireRWMutex
func syncSemacquireRWMutex(s *uint32, lifo bool, skipframes int) { rtYield() }

//go:linkname syncSemacquireRWMutexR sync.runtime_SemacquireRWMutexR
func syncSemacquireRWMutexR(s *uint32, lifo bool, skipframes int) { rtYield() }

//go:linkname syncSemacquireWaitGroup sync.runtime_SemacquireWaitGroup
func syncSemacquireWaitGroup(s *uint32, synctestDurable bool) { rtYield() }

//go:linkname syncSemrelease sync.runtime_Semrelease
func syncSemrelease(s *uint32, handoff bool, skipframes int) {}

//go:linkname syncNotifyListAdd sync.runtime_notifyListAdd
func syncNotifyListAdd(l unsafe.Pointer) uint32 { return 0 }

//go:linkname syncNotifyListWait sync.runtime_notifyListWait
func syncNotifyListWait(l unsafe.Pointer, t uint32) { rtYield() }

//go:linkname syncNotifyListNotifyAll sync.runtime_notifyListNotifyAll
func syncNotifyListNotifyAll(l unsafe.Pointer) {}

//go:linkname syncNotifyListNotifyOne sync.runtime_notifyListNotifyOne
func syncNotifyListNotifyOne(l unsafe.Pointer) {}

//go:linkname syncNotifyListCheck sync.runtime_notifyListCheck
func syncNotifyListCheck(sz uintptr) {}

//go:linkname syncProcPin sync.runtime_procPin
func syncProcPin() int { return 0 }

//go:linkname syncProcUnpin sync.runtime_procUnpin
func syncProcUnpin() {}

//go:linkname syncRegisterPoolCleanup sync.runtime_registerPoolCleanup
func syncRegisterPoolCleanup(f func()) {}

//go:linkname synctestIsInBubble internal/synctest.IsInBubble
func synctestIsInBubble() bool { return false }

//go:linkname synctestAcquire internal/synctest.acquire
func synctestAcquire() any { return nil }

//go:linkname synctestRelease internal/synctest.release
func synctestRelease() {}

//go:linkname synctestInBubble internal/synctest.inBubble
func synctestInBubble(b unsafe.Pointer, f func()) { f() }

//go:linkname synctestAssociate internal/synctest.associate
func synctestAssociate(p unsafe.Pointer) int { return 0 }

//go:linkname synctestDisassociate internal/synctest.disassociate
func synctestDisassociate(p unsafe.Pointer) {}

//go:linkname synctestIsAssociated internal/synctest.isAssociated
func synctestIsAssociated(p unsafe.Pointer) bool { return false }
`, spec.GOOS, spec.GOARCH)

	return &PackageFiles{
		ImportPath: "runtime",
		Dir:        "<llgo2/runtime>",
		IsStd:      true,
		GoVersion:  goVer,
		Sources:    []frontend.SourceFile{{Name: "<llgo2/runtime>/runtime.go", Src: src}},
		Imports:    nil,
	}
}
