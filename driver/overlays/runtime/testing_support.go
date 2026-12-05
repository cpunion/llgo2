//go:build llgo2

package runtime

import "unsafe"

// Standard Go runtime APIs required by unmodified GOROOT testing, runtime/debug,
// runtime/pprof, runtime/trace, and internal/fuzz.

func Version() string { return "go1.27.3" }

func LockOSThread()   {}
func UnlockOSThread() {}

func NumCgoCall() int64     { return 0 }
func SetDefaultGOMAXPROCS() {}

var MemProfileRate int = 512 * 1024

type MemStats struct {
	Alloc         uint64
	TotalAlloc    uint64
	Sys           uint64
	Lookups       uint64
	Mallocs       uint64
	Frees         uint64
	HeapAlloc     uint64
	HeapSys       uint64
	HeapIdle      uint64
	HeapInuse     uint64
	HeapReleased  uint64
	HeapObjects   uint64
	StackInuse    uint64
	StackSys      uint64
	MSpanInuse    uint64
	MSpanSys      uint64
	MCacheInuse   uint64
	MCacheSys     uint64
	BuckHashSys   uint64
	GCSys         uint64
	OtherSys      uint64
	NextGC        uint64
	LastGC        uint64
	PauseTotalNs  uint64
	PauseNs       [256]uint64
	PauseEnd      [256]uint64
	NumGC         uint32
	NumForcedGC   uint32
	GCCPUFraction float64
	EnableGC      bool
	DebugGC       bool
	BySize        [61]struct {
		Size    uint32
		Mallocs uint64
		Frees   uint64
	}
}

func ReadMemStats(m *MemStats) {
	if m == nil {
		return
	}
	mallocs := rtMemStatsMallocs()
	frees := rtMemStatsFrees()
	totalBytes := rtMemStatsBytes()
	*m = MemStats{
		Alloc:      totalBytes,
		TotalAlloc: totalBytes,
		Mallocs:    mallocs,
		Frees:      frees,
		EnableGC:   true,
	}
}

type StackRecord struct {
	Stack0 [32]uintptr
}

func (r *StackRecord) Stack() []uintptr {
	for i, v := range r.Stack0 {
		if v == 0 {
			return r.Stack0[0:i]
		}
	}
	return r.Stack0[0:]
}

type MemProfileRecord struct {
	AllocBytes, FreeBytes     int64
	AllocObjects, FreeObjects int64
	Stack0                    [32]uintptr
}

func (r *MemProfileRecord) InUseBytes() int64   { return r.AllocBytes - r.FreeBytes }
func (r *MemProfileRecord) InUseObjects() int64 { return r.AllocObjects - r.FreeObjects }
func (r *MemProfileRecord) Stack() []uintptr {
	for i, v := range r.Stack0 {
		if v == 0 {
			return r.Stack0[0:i]
		}
	}
	return r.Stack0[0:]
}

type BlockProfileRecord struct {
	Count  int64
	Cycles int64
	StackRecord
}

func MemProfile(p []MemProfileRecord, inuseZero bool) (n int, ok bool) { return 0, true }
func GoroutineProfile(p []StackRecord) (n int, ok bool)                { return 0, true }
func ThreadCreateProfile(p []StackRecord) (n int, ok bool)             { return 0, true }
func BlockProfile(p []BlockProfileRecord) (n int, ok bool)             { return 0, true }
func MutexProfile(p []BlockProfileRecord) (n int, ok bool)             { return 0, true }
func SetBlockProfileRate(rate int)                                     {}
func SetMutexProfileFraction(rate int) int                             { return 0 }
func SetCPUProfileRate(hz int)                                         {}
func CPUProfile() []byte                                               { return nil }

func StartTrace() error { return nil }
func StopTrace()        {}
func ReadTrace() []byte { return nil }

// Linkname bridges required by GOROOT runtime/debug, runtime/pprof, runtime/trace, testing.

//go:linkname debugSetGCPercent runtime/debug.setGCPercent
func debugSetGCPercent(in int32) int32 { return 100 }

//go:linkname debugSetMaxStack runtime/debug.setMaxStack
func debugSetMaxStack(in int) int { return 1 << 30 }

//go:linkname debugSetMaxThreads runtime/debug.setMaxThreads
func debugSetMaxThreads(in int) int { return 10000 }

//go:linkname debugSetPanicOnFault runtime/debug.setPanicOnFault
func debugSetPanicOnFault(new bool) bool { return false }

//go:linkname debugSetMemoryLimit runtime/debug.setMemoryLimit
func debugSetMemoryLimit(in int64) int64 { return 1<<63 - 1 }

//go:linkname debugFreeOSMemory runtime/debug.freeOSMemory
func debugFreeOSMemory() {}

//go:linkname debugModinfo runtime/debug.modinfo
func debugModinfo() string { return "" }

//go:linkname debugReadGCStats runtime/debug.readGCStats
func debugReadGCStats(pauses *[]uint64) {}

//go:linkname pprofCyclesPerSecond runtime/pprof.runtime_cyclesPerSecond
func pprofCyclesPerSecond() int64 { return 1000000000 }

//go:linkname pprofReadProfile runtime/pprof.readProfile
func pprofReadProfile() (data []uint64, tags []unsafe.Pointer, eof bool) { return nil, nil, true }

//go:linkname pprofSetProfLabel runtime/pprof.runtime_setProfLabel
func pprofSetProfLabel(labels unsafe.Pointer) {}

//go:linkname pprofGetProfLabel runtime/pprof.runtime_getProfLabel
func pprofGetProfLabel() unsafe.Pointer { return nil }

//go:linkname pprofGoroutineProfileWithLabels runtime/pprof.runtime_goroutineProfileWithLabels
func pprofGoroutineProfileWithLabels(p []byte, labels []unsafe.Pointer) (n int, ok bool) {
	return 0, true
}

//go:linkname pprofMemProfile runtime.pprof_memProfileInternal
func pprofMemProfile(p []byte, inuseZero bool) (n int, ok bool) {
	return 0, true
}

//go:linkname pprofBlockProfile runtime.pprof_blockProfileInternal
func pprofBlockProfile(p []byte) (n int, ok bool) {
	return 0, true
}

//go:linkname pprofMutexProfile runtime.pprof_mutexProfileInternal
func pprofMutexProfile(p []byte) (n int, ok bool) {
	return 0, true
}

//go:linkname pprofThreadCreateProfile runtime.pprof_threadCreateInternal
func pprofThreadCreateProfile(p []byte) (n int, ok bool) {
	return 0, true
}

//go:linkname pprofMakeProfStack runtime.pprof_makeProfStack
func pprofMakeProfStack() []uintptr { return make([]uintptr, 64) }

//go:linkname pprofFPTracebackPCs runtime.pprof_fpTracebackPCs
func pprofFPTracebackPCs(skip int, pcBuf []uintptr) int { return 0 }

//go:linkname pprofExpandFinalInlineFrame runtime.pprof_expandFinalInlineFrame
func pprofExpandFinalInlineFrame(stk []uintptr) []uintptr { return stk }

//go:linkname traceUserTaskCreate runtime/trace.userTaskCreate
func traceUserTaskCreate(id, parentID uint64, taskType string) {}

//go:linkname traceUserTaskEnd runtime/trace.userTaskEnd
func traceUserTaskEnd(id uint64) {}

//go:linkname traceUserRegion runtime/trace.userRegion
func traceUserRegion(id, mode uint64, regionType string) {}

//go:linkname traceUserLog runtime/trace.userLog
func traceUserLog(id uint64, category, message string) {}

//go:linkname traceReadTrace runtime/trace.runtime_readTrace
func traceReadTrace() []byte { return nil }

//go:linkname traceStartTrace runtime/trace.runtime_startTrace
func traceStartTrace() error { return nil }

//go:linkname traceStopTrace runtime/trace.runtime_stopTrace
func traceStopTrace() {}

//go:linkname debugSetTraceback runtime/debug.SetTraceback
func debugSetTraceback(level string) {}

//go:linkname traceAdvance runtime.traceAdvance
func traceAdvance(stopTrace bool) {}

//go:linkname traceClockNow runtime.traceClockNow
func traceClockNow() int64 { return 0 }

//go:linkname pprofGoroutineProfileWithLabels2 runtime.pprof_goroutineProfileWithLabels
func pprofGoroutineProfileWithLabels2(p []byte, labels []unsafe.Pointer) (n int, ok bool) {
	return 0, true
}

//go:linkname pprofGoroutineLeakProfileWithLabels runtime.pprof_goroutineLeakProfileWithLabels
func pprofGoroutineLeakProfileWithLabels(p []byte, labels []unsafe.Pointer) (n int, ok bool) {
	return 0, true
}

//go:linkname pprofFrameStartLine runtime/pprof.runtime_FrameStartLine
func pprofFrameStartLine(f *Frame) int { return 0 }

//go:linkname pprofFrameSymbolName runtime/pprof.runtime_FrameSymbolName
func pprofFrameSymbolName(f *Frame) string {
	if f == nil {
		return ""
	}
	return f.Function
}

//go:linkname pprofExpandFinalInlineFrame2 runtime/pprof.runtime_expandFinalInlineFrame
func pprofExpandFinalInlineFrame2(stk []uintptr) []uintptr { return stk }

//go:linkname pprofGoroutineLeakCount runtime/pprof.runtime_goroutineleakcount
func pprofGoroutineLeakCount() int { return 0 }

//go:linkname pprofGoroutineLeakGC runtime/pprof.runtime_goroutineLeakGC
func pprofGoroutineLeakGC() {}

//go:linkname pprofMachVMRegion runtime/pprof.mach_vm_region
func pprofMachVMRegion(address, regionSize *uint64, info unsafe.Pointer) int32 { return -1 }

//go:linkname pprofProcRegionFilename runtime/pprof.proc_regionfilename
func pprofProcRegionFilename(pid int, address uint64, buf *byte, buflen int64) int32 { return 0 }

func setCrashFD(fd uintptr) uintptr { return ^uintptr(0) }

//go:linkname traceClockUnitsPerSecond runtime/trace.runtime_traceClockUnitsPerSecond
func traceClockUnitsPerSecond() uint64 { return 1000000000 }

type PanicNilError struct {
	_ [0]*PanicNilError
}

func (*PanicNilError) Error() string { return "panic called with nil argument" }
func (*PanicNilError) RuntimeError() {}

//go:linkname syncSemacquire sync.runtime_Semacquire
func syncSemacquire(s *uint32) {
	rtSemaAcquire(s)
}

//go:linkname syncTestBlockCleanup sync_test.runtime_blockUntilEmptyCleanupQueue
func syncTestBlockCleanup(timeout int64) bool {
	GC()
	return true
}
