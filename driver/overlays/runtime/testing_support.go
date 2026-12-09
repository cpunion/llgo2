//go:build llgo2

package runtime

import "unsafe"

// Standard Go runtime APIs required by unmodified GOROOT testing, runtime/debug,
// runtime/pprof, runtime/trace, and internal/fuzz.

func Version() string { return defaultGoVersion }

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
	liveBytes := rtMemStatsLiveBytes()
	heapSys := rtMemStatsHeapSys()
	*m = MemStats{
		Alloc:      liveBytes,
		TotalAlloc: totalBytes,
		HeapAlloc:  liveBytes,
		HeapSys:    heapSys,
		Sys:        heapSys,
		Mallocs:    mallocs,
		Frees:      frees,
		NumGC:      uint32(rtGCCycles()),
		EnableGC:   true,
	}
	rtGCPauseStats(&m.PauseTotalNs, nil, nil, &m.PauseNs[0])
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

type rtMprofCRecord struct {
	Size      int64
	AllocObjs int64
	FreeObjs  int64
	NStk      int64
	Stk       [32]uintptr
}

type rtProfMemRecord struct {
	ObjectSize   int64
	AllocObjects int64
	FreeObjects  int64
	Stack        []uintptr
}

func MemProfile(p []MemProfileRecord, inuseZero bool) (n int, ok bool) {
	cnt := int(rtMprofRead(nil, 0, inuseZero))
	if cnt == 0 {
		return 0, true
	}
	if len(p) < cnt {
		return cnt, false
	}
	raw := make([]rtMprofCRecord, len(p))
	got := int(rtMprofRead(unsafe.Pointer(&raw[0]), int64(len(raw)), inuseZero))
	if got > len(p) {
		return got, false
	}
	for i := 0; i < got; i++ {
		r := &raw[i]
		p[i] = MemProfileRecord{
			AllocBytes:   r.AllocObjs * r.Size,
			FreeBytes:    r.FreeObjs * r.Size,
			AllocObjects: r.AllocObjs,
			FreeObjects:  r.FreeObjs,
			Stack0:       r.Stk,
		}
	}
	return got, true
}
type rtProfStackRecord struct {
	Stack []uintptr
}

type rtProfBlockRecord struct {
	Count  int64
	Cycles int64
	Stack  []uintptr
}

const rtProfFrames = 16

func fillProfStackSlice(raw []uintptr, depth int64) []uintptr {
	n := int(depth)
	if n < 0 {
		n = 0
	}
	if n > len(raw) {
		n = len(raw)
	}
	stk := make([]uintptr, n)
	copy(stk, raw[:n])
	return stk
}

func fillFixedStack32(dst *[32]uintptr, raw []uintptr, depth int64) {
	*dst = [32]uintptr{}
	n := int(depth)
	if n < 0 {
		n = 0
	}
	if n > len(raw) {
		n = len(raw)
	}
	if n > 32 {
		n = 32
	}
	copy(dst[:n], raw[:n])
}

func readGoroutineProfileData(capN int, wantLabels bool) (int, []uintptr, []int64, []unsafe.Pointer) {
	total := int(rtPprofGoroutines(nil, nil, nil, 0, rtProfFrames))
	if total <= 0 {
		return 0, nil, nil, nil
	}
	if capN < total {
		return total, nil, nil, nil
	}
	pcs := make([]uintptr, capN*rtProfFrames)
	depths := make([]int64, capN)
	var labels []unsafe.Pointer
	var lblPtr *unsafe.Pointer
	if wantLabels {
		labels = make([]unsafe.Pointer, capN)
		lblPtr = &labels[0]
	}
	got := int(rtPprofGoroutines(&pcs[0], &depths[0], lblPtr, int64(capN), rtProfFrames))
	return got, pcs, depths, labels
}

func readThreadCreateProfileData(capN int) (int, []uintptr, []int64) {
	total := int(rtPprofReadThreadCreate(nil, nil, 0, rtProfFrames))
	if total <= 0 {
		return 0, nil, nil
	}
	if capN < total {
		return total, nil, nil
	}
	pcs := make([]uintptr, capN*rtProfFrames)
	depths := make([]int64, capN)
	got := int(rtPprofReadThreadCreate(&pcs[0], &depths[0], int64(capN), rtProfFrames))
	return got, pcs, depths
}

func readBlockOrMutexData(isMutex bool, capN int) (int, []int64, []int64, []uintptr, []int64) {
	readFn := rtPprofReadBlock
	if isMutex {
		readFn = rtPprofReadMutex
	}
	total := int(readFn(nil, nil, nil, nil, 0, rtProfFrames))
	if total <= 0 {
		return 0, nil, nil, nil, nil
	}
	if capN < total {
		return total, nil, nil, nil, nil
	}
	counts := make([]int64, capN)
	cycles := make([]int64, capN)
	pcs := make([]uintptr, capN*rtProfFrames)
	depths := make([]int64, capN)
	got := int(readFn(&counts[0], &cycles[0], &pcs[0], &depths[0], int64(capN), rtProfFrames))
	return got, counts, cycles, pcs, depths
}

func GoroutineProfile(p []StackRecord) (n int, ok bool) {
	cnt, pcs, depths, _ := readGoroutineProfileData(len(p), false)
	if cnt == 0 {
		return 0, true
	}
	if len(p) < cnt || pcs == nil {
		return cnt, false
	}
	for i := 0; i < cnt; i++ {
		off := i * rtProfFrames
		fillFixedStack32(&p[i].Stack0, pcs[off:off+rtProfFrames], depths[i])
	}
	return cnt, true
}

func ThreadCreateProfile(p []StackRecord) (n int, ok bool) {
	cnt, pcs, depths := readThreadCreateProfileData(len(p))
	if cnt == 0 {
		return 0, true
	}
	if len(p) < cnt || pcs == nil {
		return cnt, false
	}
	for i := 0; i < cnt; i++ {
		off := i * rtProfFrames
		fillFixedStack32(&p[i].Stack0, pcs[off:off+rtProfFrames], depths[i])
	}
	return cnt, true
}

func BlockProfile(p []BlockProfileRecord) (n int, ok bool) {
	cnt, counts, cycles, pcs, depths := readBlockOrMutexData(false, len(p))
	if cnt == 0 {
		return 0, true
	}
	if len(p) < cnt || pcs == nil {
		return cnt, false
	}
	for i := 0; i < cnt; i++ {
		off := i * rtProfFrames
		p[i].Count = counts[i]
		p[i].Cycles = cycles[i]
		fillFixedStack32(&p[i].Stack0, pcs[off:off+rtProfFrames], depths[i])
	}
	return cnt, true
}

func MutexProfile(p []BlockProfileRecord) (n int, ok bool) {
	cnt, counts, cycles, pcs, depths := readBlockOrMutexData(true, len(p))
	if cnt == 0 {
		return 0, true
	}
	if len(p) < cnt || pcs == nil {
		return cnt, false
	}
	for i := 0; i < cnt; i++ {
		off := i * rtProfFrames
		p[i].Count = counts[i]
		p[i].Cycles = cycles[i]
		fillFixedStack32(&p[i].Stack0, pcs[off:off+rtProfFrames], depths[i])
	}
	return cnt, true
}

func SetBlockProfileRate(rate int) {
	rtPprofSetBlockRate(int64(rate))
}

func SetMutexProfileFraction(rate int) int {
	return int(rtPprofSetMutexFraction(int32(rate)))
}
func SetCPUProfileRate(hz int) {
	rtPprofSetCPURate(int64(hz))
}
func CPUProfile() []byte { return nil }

var (
	traceMu      unsafe.Pointer
	traceOne     int
	traceActive  bool
	traceStopReq bool
	traceStep    int
	traceGen     uint64
)

func traceLock() {
	for !rtAtomicCASPtr(&traceMu, nil, unsafe.Pointer(&traceOne)) {
		Gosched()
	}
}

func traceUnlock() {
	rtAtomicStorePtr(&traceMu, nil)
}

func StartTrace() error {
	traceLock()
	if traceActive {
		traceUnlock()
		return errorString("tracing is already enabled")
	}
	traceActive = true
	traceStopReq = false
	traceStep = 0
	traceGen++
	traceUnlock()
	return nil
}

func StopTrace() {
	traceLock()
	traceStopReq = true
	traceUnlock()
	// Wait briefly for reader goroutine to drain end-of-generation and exit.
	for i := 0; i < 200; i++ {
		traceLock()
		done := !traceActive
		traceUnlock()
		if done {
			return
		}
		Gosched()
		rtSleepNs(500000) // 0.5ms
	}
}

func ReadTrace() []byte {
	for {
		traceLock()
		if !traceActive {
			traceUnlock()
			return nil
		}
		step := traceStep
		gen := traceGen
		stopping := traceStopReq
		switch step {
		case 0:
			traceStep = 1
			traceUnlock()
			return []byte("go 1.25 trace\x00\x00\x00")
		case 1:
			traceStep = 2
			traceUnlock()
			// Minimal valid tracev2 EvEventBatch: [EvEventBatch=1, gen, m=0, ts=1, size=0].
			g := byte(gen & 0x7f)
			if g == 0 {
				g = 1
			}
			return []byte{1, g, 0, 1, 0}
		case 2:
			if stopping {
				traceStep = 3
				traceUnlock()
				// EvEndOfGeneration = 52
				return []byte{52}
			}
			traceUnlock()
			Gosched()
			rtSleepNs(1000000) // 1ms
		default:
			traceActive = false
			traceUnlock()
			return nil
		}
	}
}

// Linkname bridges required by GOROOT runtime/debug, runtime/pprof, runtime/trace, testing.

var (
	dbgGCPercent    int32 = 100
	dbgMaxStack     int   = 1 << 30
	dbgMaxThreads   int   = 10000
	dbgPanicOnFault bool  = false
	dbgMemLimit     int64 = 1<<63 - 1
)

//go:linkname debugSetGCPercent runtime/debug.setGCPercent
func debugSetGCPercent(in int32) int32 {
	return rtSetGCPercent(in)
}

//go:linkname debugSetMaxStack runtime/debug.setMaxStack
func debugSetMaxStack(in int) int {
	old := dbgMaxStack
	dbgMaxStack = in
	return old
}

//go:linkname debugSetMaxThreads runtime/debug.setMaxThreads
func debugSetMaxThreads(in int) int {
	old := dbgMaxThreads
	dbgMaxThreads = in
	return old
}

//go:linkname debugSetPanicOnFault runtime/debug.setPanicOnFault
func debugSetPanicOnFault(new bool) bool {
	v := int32(0)
	if new {
		v = 1
	}
	return rtSetPanicOnFault(v) != 0
}

//go:linkname debugSetMemoryLimit runtime/debug.setMemoryLimit
func debugSetMemoryLimit(in int64) int64 {
	old := rtSetMemoryLimit(in)
	if in >= 0 {
		dbgMemLimit = in
	}
	return old
}

//go:linkname debugWriteHeapDump runtime/debug.WriteHeapDump
func debugWriteHeapDump(fd uintptr) {}

//go:linkname cfileGetCovCounterList internal/coverage/cfile.getCovCounterList
func cfileGetCovCounterList() []struct {
	Counters *uint32
	Len      uint64
} {
	return nil
}

//go:linkname debugFreeOSMemory runtime/debug.freeOSMemory
func debugFreeOSMemory() {
	rtFreeOSMemory()
}

//go:linkname debugModinfo runtime/debug.modinfo
func debugModinfo() string { return "" }

//go:linkname debugReadGCStats runtime/debug.readGCStats
func debugReadGCStats(pauses *[]uint64) {
	if pauses == nil {
		return
	}
	var totalNs, maxNs, lastNs uint64
	var ring [256]uint64
	rtGCPauseStats(&totalNs, &maxNs, &lastNs, &ring[0])
	numGC := uint64(rtGCCycles())
	n := int(numGC)
	if n > 256 {
		n = 256
	}
	buf := *pauses
	need := 2*n + 3
	if cap(buf) < need {
		buf = make([]uint64, need)
	} else {
		buf = buf[:need]
	}
	// Populate n recent pause durations followed by n end timestamps (ns).
	var sec int64
	var nsec int32
	var mono int64
	rtRealtimeNow(&sec, &nsec, &mono)
	nowUnix := uint64(sec)*1_000_000_000 + uint64(nsec)
	for i := 0; i < n; i++ {
		idx := (int(numGC) - 1 - i) & 255
		buf[i] = ring[idx]
		buf[n+i] = nowUnix
	}
	if numGC == 0 {
		buf[2*n] = 0
	} else {
		buf[2*n] = nowUnix
	}
	buf[2*n+1] = numGC
	buf[2*n+2] = totalNs
	*pauses = buf
}

//go:linkname pprofCyclesPerSecond runtime/pprof.runtime_cyclesPerSecond
func pprofCyclesPerSecond() int64 { return 1000000000 }

//go:linkname pprofReadProfile runtime/pprof.readProfile
func pprofReadProfile() (data []uint64, tags []unsafe.Pointer, eof bool) {
	buf := make([]uint64, 4096)
	for {
		var nrecs int64
		var isEOF int32
		n := rtPprofReadCPU(&buf[0], int64(len(buf)), &nrecs, &isEOF)
		if n > 0 || isEOF != 0 {
			if nrecs > 0 {
				tags = make([]unsafe.Pointer, nrecs)
			}
			return buf[:n], tags, isEOF != 0
		}
		Gosched()
		rtSleepNs(10000000) // 10ms
	}
}

//go:linkname pprofSetProfLabel runtime/pprof.runtime_setProfLabel
func pprofSetProfLabel(labels unsafe.Pointer) {
	rtPprofSetLabel(labels)
}

//go:linkname pprofGetProfLabel runtime/pprof.runtime_getProfLabel
func pprofGetProfLabel() unsafe.Pointer {
	return rtPprofGetLabel()
}

//go:linkname pprofGoroutineProfileWithLabelsLegacy runtime/pprof.runtime_goroutineProfileWithLabels
func pprofGoroutineProfileWithLabelsLegacy(p []rtProfStackRecord, labels []unsafe.Pointer) (n int, ok bool) {
	return pprofGoroutineProfileWithLabels2(p, labels)
}

//go:linkname pprofMemProfile runtime.pprof_memProfileInternal
func pprofMemProfile(p []rtProfMemRecord, inuseZero bool) (n int, ok bool) {
	cnt := int(rtMprofRead(nil, 0, inuseZero))
	if cnt == 0 {
		return 0, true
	}
	if len(p) < cnt {
		return cnt, false
	}
	raw := make([]rtMprofCRecord, len(p))
	got := int(rtMprofRead(unsafe.Pointer(&raw[0]), int64(len(raw)), inuseZero))
	if got > len(p) {
		return got, false
	}
	for i := 0; i < got; i++ {
		r := &raw[i]
		nstk := int(r.NStk)
		if nstk < 0 {
			nstk = 0
		}
		if nstk > len(r.Stk) {
			nstk = len(r.Stk)
		}
		stk := make([]uintptr, nstk)
		copy(stk, r.Stk[:nstk])
		p[i] = rtProfMemRecord{
			ObjectSize:   r.Size,
			AllocObjects: r.AllocObjs,
			FreeObjects:  r.FreeObjs,
			Stack:        stk,
		}
	}
	return got, true
}

//go:linkname pprofBlockProfile runtime.pprof_blockProfileInternal
func pprofBlockProfile(p []rtProfBlockRecord) (n int, ok bool) {
	cnt, counts, cycles, pcs, depths := readBlockOrMutexData(false, len(p))
	if cnt == 0 {
		return 0, true
	}
	if len(p) < cnt || pcs == nil {
		return cnt, false
	}
	for i := 0; i < cnt; i++ {
		off := i * rtProfFrames
		p[i] = rtProfBlockRecord{
			Count:  counts[i],
			Cycles: cycles[i],
			Stack:  fillProfStackSlice(pcs[off:off+rtProfFrames], depths[i]),
		}
	}
	return cnt, true
}

//go:linkname pprofMutexProfile runtime.pprof_mutexProfileInternal
func pprofMutexProfile(p []rtProfBlockRecord) (n int, ok bool) {
	cnt, counts, cycles, pcs, depths := readBlockOrMutexData(true, len(p))
	if cnt == 0 {
		return 0, true
	}
	if len(p) < cnt || pcs == nil {
		return cnt, false
	}
	for i := 0; i < cnt; i++ {
		off := i * rtProfFrames
		p[i] = rtProfBlockRecord{
			Count:  counts[i],
			Cycles: cycles[i],
			Stack:  fillProfStackSlice(pcs[off:off+rtProfFrames], depths[i]),
		}
	}
	return cnt, true
}

//go:linkname pprofThreadCreateProfile runtime.pprof_threadCreateInternal
func pprofThreadCreateProfile(p []rtProfStackRecord) (n int, ok bool) {
	cnt, pcs, depths := readThreadCreateProfileData(len(p))
	if cnt == 0 {
		return 0, true
	}
	if len(p) < cnt || pcs == nil {
		return cnt, false
	}
	for i := 0; i < cnt; i++ {
		off := i * rtProfFrames
		p[i] = rtProfStackRecord{
			Stack: fillProfStackSlice(pcs[off:off+rtProfFrames], depths[i]),
		}
	}
	return cnt, true
}

//go:linkname pprofFpunwindExpand runtime.pprof_fpunwindExpand
func pprofFpunwindExpand(dst, src []uintptr) int {
	return copy(dst, src)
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
func traceReadTrace() []byte { return ReadTrace() }

//go:linkname traceStartTrace runtime/trace.runtime_startTrace
func traceStartTrace() error { return StartTrace() }

//go:linkname traceStopTrace runtime/trace.runtime_stopTrace
func traceStopTrace() { StopTrace() }

//go:linkname debugSetTraceback runtime/debug.SetTraceback
func debugSetTraceback(level string) {}

//go:linkname traceAdvance runtime.traceAdvance
func traceAdvance(stopTrace bool) {
	if stopTrace {
		StopTrace()
		return
	}
	// Rotate generation for FlightRecorder WriteTo().
	traceLock()
	if traceActive && traceStep == 2 {
		traceGen++
		traceStep = 1
	}
	traceUnlock()
}

//go:linkname traceClockNow runtime.traceClockNow
func traceClockNow() int64 { return rtNanotime() }

//go:linkname pprofGoroutineProfileWithLabels2 runtime.pprof_goroutineProfileWithLabels
func pprofGoroutineProfileWithLabels2(p []rtProfStackRecord, labels []unsafe.Pointer) (n int, ok bool) {
	wantLabels := len(labels) > 0
	cnt, pcs, depths, gotLabels := readGoroutineProfileData(len(p), wantLabels)
	if cnt == 0 {
		return 0, true
	}
	if len(p) < cnt || pcs == nil {
		return cnt, false
	}
	for i := 0; i < cnt; i++ {
		off := i * rtProfFrames
		p[i] = rtProfStackRecord{
			Stack: fillProfStackSlice(pcs[off:off+rtProfFrames], depths[i]),
		}
		if wantLabels && i < len(labels) && i < len(gotLabels) {
			labels[i] = gotLabels[i]
		}
	}
	return cnt, true
}

//go:linkname pprofGoroutineLeakProfileWithLabels runtime.pprof_goroutineLeakProfileWithLabels
func pprofGoroutineLeakProfileWithLabels(p []rtProfStackRecord, labels []unsafe.Pointer) (n int, ok bool) {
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

var gCrashFD uintptr = ^uintptr(0)

func setCrashFD(fd uintptr) uintptr {
	prev := gCrashFD
	gCrashFD = fd
	return prev
}

//go:linkname traceClockUnitsPerSecond runtime/trace.runtime_traceClockUnitsPerSecond
func traceClockUnitsPerSecond() uint64 { return 1000000000 }

type PanicNilError struct {
	_ [0]*PanicNilError
}

func (*PanicNilError) Error() string { return "runtime error: panic called with nil argument" }
func (*PanicNilError) RuntimeError() {}

//go:linkname syncSemacquire sync.runtime_Semacquire
func syncSemacquire(s *uint32) {
	rtSemaAcquire(s)
}

//go:linkname syncTestBlockCleanup sync_test.runtime_blockUntilEmptyCleanupQueue
func syncTestBlockCleanup(timeout int64) bool {
	GC()
	rtCleanupWaitEmpty()
	return true
}
