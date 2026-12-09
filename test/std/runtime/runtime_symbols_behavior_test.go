package runtime_test

import (
	"runtime"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"
)

func TestRuntimeCoreMemoryAndStackAPIs(t *testing.T) {
	if runtime.GOROOT() == "" {
		t.Log("runtime.GOROOT() returned empty (allowed when GOROOT unset)")
	}
	if runtime.NumGoroutine() < 1 {
		t.Fatalf("NumGoroutine = %d, want >= 1", runtime.NumGoroutine())
	}
	if cgoCalls := runtime.NumCgoCall(); cgoCalls < 0 {
		t.Fatalf("NumCgoCall = %d, want >= 0", cgoCalls)
	}

	var p runtime.Pinner
	buf := make([]byte, 32)
	p.Pin(&buf[0])
	p.Unpin()

	obj := new(int64)
	var cleaned atomic.Bool
	var c runtime.Cleanup = runtime.AddCleanup(obj, func(flag *atomic.Bool) {
		flag.Store(true)
	}, &cleaned)
	c.Stop()
	if cleaned.Load() {
		t.Fatal("Cleanup ran even though Stop was called")
	}
	runtime.KeepAlive(obj)

	finObj := new([16]byte)
	runtime.SetFinalizer(finObj, func(p *[16]byte) { _ = p })
	runtime.SetFinalizer(finObj, nil)
	runtime.KeepAlive(finObj)

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	if ms.Sys == 0 && ms.Alloc == 0 && ms.TotalAlloc == 0 {
		t.Fatalf("MemStats all zero: %+v", ms)
	}

	stk := make([]byte, 4096)
	n := runtime.Stack(stk, false)
	if n == 0 {
		t.Fatal("runtime.Stack returned 0 bytes")
	}

	runtime.LockOSThread()
	runtime.UnlockOSThread()
}

func TestRuntimeErrorsAndProfilingAPIs(t *testing.T) {
	defer func() {
		r := recover()
		tae, ok := r.(*runtime.TypeAssertionError)
		if !ok {
			t.Fatalf("expected *runtime.TypeAssertionError, got %T (%v)", r, r)
		}
		if tae.Error() == "" {
			t.Fatal("TypeAssertionError.Error empty")
		}
		tae.RuntimeError()
	}()
	var v any = "not-an-int"
	_ = v.(int)
}

func TestPanicNilErrorMethodAndProfiles(t *testing.T) {
	var pne runtime.PanicNilError
	pne.RuntimeError()

	_ = runtime.MemProfileRate
	memRecs := make([]runtime.MemProfileRecord, 4)
	if n, ok := runtime.MemProfile(memRecs, true); n < 0 || (!ok && n <= len(memRecs)) {
		t.Fatalf("MemProfile = (%d, %v)", n, ok)
	}

	runtime.SetBlockProfileRate(1)
	defer runtime.SetBlockProfileRate(0)
	blkRecs := make([]runtime.BlockProfileRecord, 4)
	if n, ok := runtime.BlockProfile(blkRecs); n < 0 || (!ok && n <= len(blkRecs)) {
		t.Fatalf("BlockProfile = (%d, %v)", n, ok)
	}

	oldFrac := runtime.SetMutexProfileFraction(1)
	defer runtime.SetMutexProfileFraction(oldFrac)
	if n, ok := runtime.MutexProfile(blkRecs); n < 0 || (!ok && n <= len(blkRecs)) {
		t.Fatalf("MutexProfile = (%d, %v)", n, ok)
	}

	stkRecs := make([]runtime.StackRecord, 8)
	if n, ok := runtime.GoroutineProfile(stkRecs); n < 0 || (!ok && n <= len(stkRecs)) {
		t.Fatalf("GoroutineProfile = (%d, %v)", n, ok)
	}
	if n, ok := runtime.ThreadCreateProfile(stkRecs); n < 0 || (!ok && n <= len(stkRecs)) {
		t.Fatalf("ThreadCreateProfile = (%d, %v)", n, ok)
	}

	runtime.SetCPUProfileRate(0)
	func() {
		defer func() { _ = recover() }()
		_ = runtime.CPUProfile()
	}()

	if err := runtime.StartTrace(); err == nil {
		traceBytes := 0
		done := make(chan struct{})
		go func() {
			defer close(done)
			for {
				b := runtime.ReadTrace()
				if b == nil {
					break
				}
				traceBytes += len(b)
			}
		}()
		time.Sleep(time.Millisecond)
		runtime.StopTrace()
		<-done
		if traceBytes <= 0 {
			t.Fatalf("expected non-empty trace output, got %d bytes", traceBytes)
		}
	} else if b := runtime.ReadTrace(); b != nil {
		t.Fatalf("ReadTrace without StartTrace = %d bytes, want nil", len(b))
	}

	runtime.SetCgoTraceback(0, unsafe.Pointer(nil), unsafe.Pointer(nil), unsafe.Pointer(nil))
	var bp func() = runtime.Breakpoint
	if bp == nil {
		t.Fatal("runtime.Breakpoint nil")
	}
}
