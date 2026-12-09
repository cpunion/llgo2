package driver

import (
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/target"
)

//go:embed overlays/runtime/*.go overlays/runtime/compat/*.go
var runtimeOverlayFS embed.FS

//go:embed overlays/runtime_cgo/*.go
var runtimeCgoOverlayFS embed.FS

//go:embed overlays/plugin/*.go
var pluginOverlayFS embed.FS

// llgo2RuntimePackage returns llgo2's minimal Go "runtime" overlay package from
// driver/overlays/runtime/*.go + version-matched driver/overlays/runtime/compat/*.go,
// replacing cmd/compile's tightly-coupled GOROOT/src/runtime while allowing all
// other GOROOT stdlib packages (internal/bytealg, internal/cpu, internal/abi,
// internal/reflectlite, reflect, fmt, encoding/json, syscall, time, os, io/fs,
// sync, sync/atomic, slices, sort, strconv, strings, bytes, unicode/utf8, math,
// cmp, ...) to compile directly from unmodified GOROOT source + Plan 9 assembly (.s)
// across Go 1.22 through Go 1.27+.
func llgo2RuntimePackage(spec *target.Spec, goVer, goroot string) *PackageFiles {
	if spec != nil && (spec.IsWasm() || spec.Embedded) {
		return freestandingRuntimePackage(spec, goVer, goroot)
	}
	entries, err := fs.ReadDir(runtimeOverlayFS, "overlays/runtime")
	if err != nil {
		panic("driver: failed to read embedded runtime overlay: " + err.Error())
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })

	gorootMinor := detectGOROOTMinor(goroot)
	if gorootMinor == 0 {
		gorootMinor = 27
	}
	rtGoVer := detectGorootVersion(goroot, goVer)
	sources := make([]frontend.SourceFile, 0, len(entries)+10)
	sources = append(sources, frontend.SourceFile{
		Name: "<llgo2/runtime>/target_consts.go",
		Src: fmt.Sprintf(`package runtime

const (
	GOOS             = %q
	GOARCH           = %q
	defaultGOROOT    = %q
	defaultGoVersion = %q
)
`, spec.GOOS, spec.GOARCH, goroot, rtGoVer),
	})
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		data, err := runtimeOverlayFS.ReadFile("overlays/runtime/" + ent.Name())
		if err != nil {
			panic("driver: failed to read runtime overlay file " + ent.Name() + ": " + err.Error())
		}
		sources = append(sources, frontend.SourceFile{
			Name: "<llgo2/runtime>/" + ent.Name(),
			Src:  string(data),
		})
	}

	addCompat := func(name string) {
		data, err := runtimeOverlayFS.ReadFile("overlays/runtime/compat/" + name)
		if err != nil {
			panic("driver: failed to read runtime compat overlay " + name + ": " + err.Error())
		}
		sources = append(sources, frontend.SourceFile{
			Name: "<llgo2/runtime>/" + name,
			Src:  string(data),
		})
	}

	// Version-selected thin contract bridges (zero source patches to GOROOT).
	if gorootMinor >= 23 {
		addCompat("abi_go123.go")
	} else {
		addCompat("abi_go122.go")
	}
	if gorootMinor >= 27 {
		addCompat("utf8_go127.go")
	} else {
		addCompat("utf8_pre127.go")
	}
	if gorootMinor >= 25 {
		addCompat("sync_wg_go125.go")
	} else {
		addCompat("sync_wg_pre125.go")
	}
	if gorootMinor < 26 {
		addCompat("syscall_pre126.go")
	}
	if spec != nil && spec.GOOS == "windows" {
		addCompat("os_windows.go")
	} else {
		addCompat("syscall_unix.go")
	}
	if gorootMinor <= 22 {
		addCompat("timer_go122.go")
		if spec != nil && spec.GOOS == "linux" {
			addCompat("syscall_linux_go122.go")
		}
	}

	var gorootFiles []string
	gorootFiles = append(gorootFiles, "complex.go", "float.go", "utf8.go")
	imports := []string{
		"internal/abi",
		"internal/chacha8rand",
		"internal/goarch",
	}

	if gorootMinor >= 27 {
		addCompat("map_swiss.go")
		addCompat("map_swiss_go127.go")
		gorootFiles = append(gorootFiles, "alg.go")
		imports = append(imports,
			"internal/byteorder",
			"internal/runtime/maps",
			"internal/runtime/sys",
		)
	} else if gorootMinor >= 24 {
		addCompat("map_swiss.go")
		if gorootMinor >= 26 {
			addCompat("map_swiss_go126.go")
		} else {
			addCompat("map_swiss_go124.go")
			if gorootMinor == 24 {
				addCompat("map_keyerr_go124.go")
			}
		}
		addCompat("alg_go124_126.go")
		hashFile := "hash64.go"
		if spec != nil && (spec.PointerSize == 4 || spec.IsWasm()) {
			hashFile = "hash32.go"
		}
		gorootFiles = append(gorootFiles, "alg.go", hashFile)
		imports = append(imports,
			"internal/byteorder",
			"internal/cpu",
			"internal/runtime/maps",
			"internal/runtime/math",
			"internal/runtime/sys",
		)
	} else {
		// Go 1.22-1.23: legacy map ABI (before internal/runtime/maps & internal/byteorder).
		addCompat("map_legacy.go")
	}

	// Reuse unmodified pure-Go GOROOT src/runtime files directly (zero patches).
	if goroot != "" {
		for _, name := range gorootFiles {
			p := filepath.Join(goroot, "src", "runtime", name)
			if data, rerr := os.ReadFile(p); rerr == nil {
				sources = append(sources, frontend.SourceFile{
					Name: p,
					Src:  string(data),
				})
			}
		}
	}

	sort.Strings(imports)
	return &PackageFiles{
		ImportPath: "runtime",
		Dir:        "<llgo2/runtime>",
		IsStd:      true,
		GoVersion:  goVer,
		Sources:    sources,
		Imports:    imports,
	}
}

// freestandingRuntimePackage returns a zero-dependency Go "runtime" package for
// Wasm (GCLinear/GCNoGC) and Embedded bare-metal (GCTiny/GCNoGC) targets, bound
// directly to runtime/c/llgo2_wasm_rt.c.
func freestandingRuntimePackage(spec *target.Spec, goVer, goroot string) *PackageFiles {
	rtGoVer := detectGorootVersion(goroot, goVer)
	src := fmt.Sprintf(`package runtime

import "unsafe"

const (
	GOOS     = %q
	GOARCH   = %q
	Compiler = "llgo2"
)

func Version() string { return %q }
func GOROOT() string  { return %q }
func NumCPU() int     { return 1 }
func GOMAXPROCS(n int) int {
	_ = n
	return 1
}

//go:linkname rtGCCollect C.__llgo2_gc_collect
func rtGCCollect()

//go:linkname rtGCCycles C.__llgo2_gc_cycles
func rtGCCycles() int64

//go:linkname rtMemStatsMallocs C.__llgo2_memstats_mallocs
func rtMemStatsMallocs() uint64

//go:linkname rtMemStatsFrees C.__llgo2_memstats_frees
func rtMemStatsFrees() uint64

//go:linkname rtMemStatsBytes C.__llgo2_memstats_bytes
func rtMemStatsBytes() uint64

//go:linkname rtMemStatsLiveBytes C.__llgo2_memstats_live_bytes
func rtMemStatsLiveBytes() uint64

//go:linkname rtMemStatsHeapSys C.__llgo2_memstats_heap_sys
func rtMemStatsHeapSys() uint64

//go:linkname rtYield C.__llgo2_yield
func rtYield()

//go:linkname rtKeepAlive C.__llgo2_keepalive
func rtKeepAlive(p unsafe.Pointer)

//go:linkname rtSetGCPercent C.__llgo2_set_gc_percent
func rtSetGCPercent(in int32) int32

func GC() { rtGCCollect() }

func Gosched() { rtYield() }

//go:noinline
func KeepAlive(x any) {
	if x != nil {
		words := (*[2]unsafe.Pointer)(unsafe.Pointer(&x))
		rtKeepAlive(words[1])
	}
}

func SetFinalizer(obj any, finalizer any) {
	_ = obj
	_ = finalizer
}

//go:linkname rtGoexit C.__llgo2_goexit
func rtGoexit()

//go:linkname rtReflectResolveOff C.__llgo2_reflect_resolve_off
func rtReflectResolveOff(base unsafe.Pointer, off int32) unsafe.Pointer

//go:linkname rtNanotime C.__llgo2_nanotime
func rtNanotime() int64

//go:linkname rtWalltimeNs C.__llgo2_walltime_ns
func rtWalltimeNs() int64

//go:linkname rtExit C.__llgo2_exit
func rtExit(code int32)

//go:linkname rtWasiArgsCount C.__llgo2_wasi_args_count
func rtWasiArgsCount() int32

//go:linkname rtWasiArgAt C.__llgo2_wasi_arg_at
func rtWasiArgAt(idx int32, out *byte, cap int32) int32

//go:linkname rtAlloc C.__llgo2_alloc_gc
func rtAlloc(size, ptrdata int64, bitmap uint64) unsafe.Pointer

//go:linkname rtMemclr C.__llgo2_memclr
func rtMemclr(ptr unsafe.Pointer, size int64)

//go:linkname rtMemmove C.__llgo2_memmove
func rtMemmove(dst, src unsafe.Pointer, size int64)

func Goexit()          { rtGoexit() }
func Breakpoint()      {}
func NumGoroutine() int { return 1 }
func LockOSThread()    {}
func UnlockOSThread()  {}
func GOMAXPROCS_stub() {}

// --- Minimal zero-import runtime hooks for GOROOT stdlib on freestanding Wasm/MCU ---

//go:linkname reflectliteResolveNameOff internal/reflectlite.resolveNameOff
func reflectliteResolveNameOff(ptrInModule unsafe.Pointer, off int32) unsafe.Pointer {
	return rtReflectResolveOff(ptrInModule, off)
}

//go:linkname reflectliteResolveTypeOff internal/reflectlite.resolveTypeOff
func reflectliteResolveTypeOff(rtype unsafe.Pointer, off int32) unsafe.Pointer {
	return rtReflectResolveOff(rtype, off)
}

//go:linkname internalSyncFatal internal/sync.fatal
func internalSyncFatal(s string) { panic(s) }

//go:linkname internalSyncThrow internal/sync.throw
func internalSyncThrow(s string) { panic(s) }

//go:linkname internalSyncSemacquireMutex internal/sync.runtime_SemacquireMutex
func internalSyncSemacquireMutex(s *uint32, lifo bool, skipframes int) {
	_ = s
	_ = lifo
	_ = skipframes
}

//go:linkname internalSyncSemrelease internal/sync.runtime_Semrelease
func internalSyncSemrelease(s *uint32, handoff bool, skipframes int) {
	_ = s
	_ = handoff
	_ = skipframes
}

//go:linkname internalSyncCanSpin internal/sync.runtime_canSpin
func internalSyncCanSpin(i int) bool { _ = i; return false }

//go:linkname internalSyncDoSpin internal/sync.runtime_doSpin
func internalSyncDoSpin() {}

//go:linkname internalSyncNanotime internal/sync.runtime_nanotime
func internalSyncNanotime() int64 { return rtNanotime() }

//go:linkname syncFatal sync.fatal
func syncFatal(s string) { panic(s) }

//go:linkname syncThrow sync.throw
func syncThrow(s string) { panic(s) }

//go:linkname syncSemacquire sync.runtime_Semacquire
func syncSemacquire(s *uint32) { _ = s }

//go:linkname syncSemacquireMutex sync.runtime_SemacquireMutex
func syncSemacquireMutex(s *uint32, lifo bool, skipframes int) { _ = s; _ = lifo; _ = skipframes }

//go:linkname syncSemacquireWaitGroup sync.runtime_SemacquireWaitGroup
func syncSemacquireWaitGroup(s *uint32, synctest bool) { _ = s; _ = synctest }

//go:linkname syncSemacquireRWMutex sync.runtime_SemacquireRWMutex
func syncSemacquireRWMutex(s *uint32, lifo bool, skipframes int) { _ = s; _ = lifo; _ = skipframes }

//go:linkname syncSemacquireRWMutexR sync.runtime_SemacquireRWMutexR
func syncSemacquireRWMutexR(s *uint32, lifo bool, skipframes int) { _ = s; _ = lifo; _ = skipframes }

//go:linkname syncSemrelease sync.runtime_Semrelease
func syncSemrelease(s *uint32, handoff bool, skipframes int) { _ = s; _ = handoff; _ = skipframes }

//go:linkname syncCanSpin sync.runtime_canSpin
func syncCanSpin(i int) bool { _ = i; return false }

//go:linkname syncDoSpin sync.runtime_doSpin
func syncDoSpin() {}

//go:linkname syncNanotime sync.runtime_nanotime
func syncNanotime() int64 { return rtNanotime() }

//go:linkname syncNotifyListAdd sync.runtime_notifyListAdd
func syncNotifyListAdd(l unsafe.Pointer) uint32 { _ = l; return 0 }

//go:linkname syncNotifyListWait sync.runtime_notifyListWait
func syncNotifyListWait(l unsafe.Pointer, t uint32) { _ = l; _ = t }

//go:linkname syncNotifyListNotifyAll sync.runtime_notifyListNotifyAll
func syncNotifyListNotifyAll(l unsafe.Pointer) { _ = l }

//go:linkname syncNotifyListNotifyOne sync.runtime_notifyListNotifyOne
func syncNotifyListNotifyOne(l unsafe.Pointer) { _ = l }

//go:linkname syncNotifyListCheck sync.runtime_notifyListCheck
func syncNotifyListCheck(sz uintptr) { _ = sz }

//go:linkname syncProcPin sync.runtime_procPin
func syncProcPin() int { return 0 }

//go:linkname syncProcUnpin sync.runtime_procUnpin
func syncProcUnpin() {}

//go:linkname syncAtomicProcPin sync/atomic.runtime_procPin
func syncAtomicProcPin() int { return 0 }

//go:linkname syncAtomicProcUnpin sync/atomic.runtime_procUnpin
func syncAtomicProcUnpin() {}

//go:linkname syncRegisterPoolCleanup sync.runtime_registerPoolCleanup
func syncRegisterPoolCleanup(f func()) { _ = f }

//go:linkname pollSemacquire internal/poll.runtime_Semacquire
func pollSemacquire(sema *uint32) { _ = sema }

//go:linkname pollSemrelease internal/poll.runtime_Semrelease
func pollSemrelease(sema *uint32) { _ = sema }

//go:linkname pollServerInit internal/poll.runtime_pollServerInit
func pollServerInit() {}

//go:linkname pollOpen internal/poll.runtime_pollOpen
func pollOpen(fd uintptr) (uintptr, int) { _ = fd; return 0, 0 }

//go:linkname pollClose internal/poll.runtime_pollClose
func pollClose(ctx uintptr) { _ = ctx }

//go:linkname pollReset internal/poll.runtime_pollReset
func pollReset(ctx uintptr, mode int) int { _ = ctx; _ = mode; return 0 }

//go:linkname pollWait internal/poll.runtime_pollWait
func pollWait(ctx uintptr, mode int) int { _ = ctx; _ = mode; return 0 }

//go:linkname pollWaitCanceled internal/poll.runtime_pollWaitCanceled
func pollWaitCanceled(ctx uintptr, mode int) { _ = ctx; _ = mode }

//go:linkname pollSetDeadline internal/poll.runtime_pollSetDeadline
func pollSetDeadline(ctx uintptr, d int64, mode int) { _ = ctx; _ = d; _ = mode }

//go:linkname pollUnblock internal/poll.runtime_pollUnblock
func pollUnblock(ctx uintptr) { _ = ctx }

//go:linkname pollIsPollServerDescriptor internal/poll.runtime_isPollServerDescriptor
func pollIsPollServerDescriptor(fd uintptr) bool { _ = fd; return false }

//go:linkname synctestAcquire internal/synctest.acquire
func synctestAcquire() any { return nil }

//go:linkname synctestRelease internal/synctest.release
func synctestRelease(v any) { _ = v }

//go:linkname jsSetEventHandler syscall/js.setEventHandler
func jsSetEventHandler(fn func() bool) { _ = fn }

//go:linkname synctestInBubble internal/synctest.inBubble
func synctestInBubble(bubble any, f func()) {
	_ = bubble
	if f != nil {
		f()
	}
}

//go:linkname timeRuntimeNow time.runtimeNow
func timeRuntimeNow() (sec int64, nsec int32, mono int64) {
	w := rtWalltimeNs()
	return w / 1000000000, int32(w - (w/1000000000)*1000000000), rtNanotime()
}

//go:linkname timeRuntimeNano time.runtimeNano
func timeRuntimeNano() int64 { return rtNanotime() }

//go:linkname timeRuntimeIsBubbled time.runtimeIsBubbled
func timeRuntimeIsBubbled() bool { return false }

//go:linkname osRuntimeArgs os.runtime_args
func osRuntimeArgs() []string {
	n := int(rtWasiArgsCount())
	if n <= 0 {
		return []string{"prog"}
	}
	out := make([]string, n)
	var buf [4096]byte
	for i := 0; i < n; i++ {
		ln := rtWasiArgAt(int32(i), &buf[0], int32(len(buf)))
		if ln > 0 {
			p := rtAlloc(int64(ln), 0, 0)
			rtMemmove(p, unsafe.Pointer(&buf[0]), int64(ln))
			out[i] = unsafe.String((*byte)(p), int(ln))
		}
	}
	return out
}

//go:linkname osBeforeExit os.runtime_beforeExit
func osBeforeExit(exitCode int) { _ = exitCode }

//go:linkname osSigpipe os.sigpipe
func osSigpipe() {}

//go:linkname syscallRuntimeEnvs syscall.runtime_envs
func syscallRuntimeEnvs() []string { return nil }

//go:linkname syscallExitImpl syscall.Exit
func syscallExitImpl(code int) { rtExit(int32(code)) }

// Single-threaded freestanding internal/runtime/atomic implementations.
//go:linkname fsAtomicLoad internal/runtime/atomic.Load
func fsAtomicLoad(p *uint32) uint32 { return *p }

//go:linkname fsAtomicLoadAcq internal/runtime/atomic.LoadAcq
func fsAtomicLoadAcq(p *uint32) uint32 { return *p }

//go:linkname fsAtomicLoad64 internal/runtime/atomic.Load64
func fsAtomicLoad64(p *uint64) uint64 { return *p }

//go:linkname fsAtomicLoadAcq64 internal/runtime/atomic.LoadAcq64
func fsAtomicLoadAcq64(p *uint64) uint64 { return *p }

//go:linkname fsAtomicLoadp internal/runtime/atomic.Loadp
func fsAtomicLoadp(p unsafe.Pointer) unsafe.Pointer { return *(*unsafe.Pointer)(p) }

//go:linkname fsAtomicLoaduintptr internal/runtime/atomic.Loaduintptr
func fsAtomicLoaduintptr(p *uintptr) uintptr { return *p }

//go:linkname fsAtomicStore internal/runtime/atomic.Store
func fsAtomicStore(p *uint32, v uint32) { *p = v }

//go:linkname fsAtomicStoreRel internal/runtime/atomic.StoreRel
func fsAtomicStoreRel(p *uint32, v uint32) { *p = v }

//go:linkname fsAtomicStore64 internal/runtime/atomic.Store64
func fsAtomicStore64(p *uint64, v uint64) { *p = v }

//go:linkname fsAtomicStoreRel64 internal/runtime/atomic.StoreRel64
func fsAtomicStoreRel64(p *uint64, v uint64) { *p = v }

//go:linkname fsAtomicStoreuintptr internal/runtime/atomic.Storeuintptr
func fsAtomicStoreuintptr(p *uintptr, v uintptr) { *p = v }

//go:linkname fsAtomicStorePointer internal/runtime/atomic.storePointer
func fsAtomicStorePointer(p *unsafe.Pointer, v unsafe.Pointer) { *p = v }

//go:linkname fsAtomicCas internal/runtime/atomic.Cas
func fsAtomicCas(p *uint32, old, new uint32) bool {
	if *p != old {
		return false
	}
	*p = new
	return true
}

//go:linkname fsAtomicCasRel internal/runtime/atomic.CasRel
func fsAtomicCasRel(p *uint32, old, new uint32) bool { return fsAtomicCas(p, old, new) }

//go:linkname fsAtomicCas64 internal/runtime/atomic.Cas64
func fsAtomicCas64(p *uint64, old, new uint64) bool {
	if *p != old {
		return false
	}
	*p = new
	return true
}

//go:linkname fsAtomicCasuintptr internal/runtime/atomic.Casuintptr
func fsAtomicCasuintptr(p *uintptr, old, new uintptr) bool {
	if *p != old {
		return false
	}
	*p = new
	return true
}

//go:linkname fsAtomicCasPointer internal/runtime/atomic.casPointer
func fsAtomicCasPointer(p *unsafe.Pointer, old, new unsafe.Pointer) bool {
	if *p != old {
		return false
	}
	*p = new
	return true
}

//go:linkname fsAtomicXadd internal/runtime/atomic.Xadd
func fsAtomicXadd(p *uint32, d int32) uint32 {
	*p = uint32(int32(*p) + d)
	return *p
}

//go:linkname fsAtomicXadd64 internal/runtime/atomic.Xadd64
func fsAtomicXadd64(p *uint64, d int64) uint64 {
	*p = uint64(int64(*p) + d)
	return *p
}

//go:linkname fsAtomicXadduintptr internal/runtime/atomic.Xadduintptr
func fsAtomicXadduintptr(p *uintptr, d uintptr) uintptr {
	*p += d
	return *p
}

//go:linkname fsAtomicXchg internal/runtime/atomic.Xchg
func fsAtomicXchg(p *uint32, v uint32) uint32 { old := *p; *p = v; return old }

//go:linkname fsAtomicXchg64 internal/runtime/atomic.Xchg64
func fsAtomicXchg64(p *uint64, v uint64) uint64 { old := *p; *p = v; return old }

//go:linkname fsAtomicXchguintptr internal/runtime/atomic.Xchguintptr
func fsAtomicXchguintptr(p *uintptr, v uintptr) uintptr { old := *p; *p = v; return old }

//go:linkname fsAtomicAnd32 internal/runtime/atomic.And32
func fsAtomicAnd32(p *uint32, v uint32) uint32 { old := *p; *p = old & v; return old }

//go:linkname fsAtomicAnd64 internal/runtime/atomic.And64
func fsAtomicAnd64(p *uint64, v uint64) uint64 { old := *p; *p = old & v; return old }

//go:linkname fsAtomicAnduintptr internal/runtime/atomic.Anduintptr
func fsAtomicAnduintptr(p *uintptr, v uintptr) uintptr { old := *p; *p = old & v; return old }

//go:linkname fsAtomicOr32 internal/runtime/atomic.Or32
func fsAtomicOr32(p *uint32, v uint32) uint32 { old := *p; *p = old | v; return old }

//go:linkname fsAtomicOr64 internal/runtime/atomic.Or64
func fsAtomicOr64(p *uint64, v uint64) uint64 { old := *p; *p = old | v; return old }

//go:linkname fsAtomicOruintptr internal/runtime/atomic.Oruintptr
func fsAtomicOruintptr(p *uintptr, v uintptr) uintptr { old := *p; *p = old | v; return old }

//go:linkname runtimeNanotime runtime.nanotime
func runtimeNanotime() int64 { return rtNanotime() }

//go:linkname runtimeWalltime runtime.walltime
func runtimeWalltime() (sec int64, nsec int32) {
	w := rtWalltimeNs()
	return w / 1000000000, int32(w - (w/1000000000)*1000000000)
}

//go:linkname mapsFatal internal/runtime/maps.fatal
func mapsFatal(s string) { panic(s) }

//go:linkname mapsRand internal/runtime/maps.rand
func mapsRand() uint64 { return uint64(rtNanotime()) | 1 }

//go:linkname mapsNewobject internal/runtime/maps.newobject
func mapsNewobject(t unsafe.Pointer) unsafe.Pointer {
	_ = t
	return rtAlloc(64, 64, ^uint64(0))
}

//go:linkname mapsNewarray internal/runtime/maps.newarray
func mapsNewarray(t unsafe.Pointer, n int) unsafe.Pointer {
	_ = t
	if n <= 0 {
		n = 1
	}
	sz := int64(n) * 64
	return rtAlloc(sz, sz, ^uint64(0))
}

//go:linkname mapsTypedmemmove internal/runtime/maps.typedmemmove
func mapsTypedmemmove(t, dst, src unsafe.Pointer) {
	_ = t
	_ = dst
	_ = src
}

//go:linkname mapsTypedmemclr internal/runtime/maps.typedmemclr
func mapsTypedmemclr(t, ptr unsafe.Pointer) {
	_ = t
	_ = ptr
}

//go:linkname mapsTypeString internal/runtime/maps.typeString
func mapsTypeString(t unsafe.Pointer) string {
	_ = t
	return "map"
}

type TypeAssertionError struct {
	_interface    string
	concrete      string
	asserted      string
	missingMethod string
}

func (*TypeAssertionError) RuntimeError() {}

func (e *TypeAssertionError) Error() string {
	inter := "interface"
	if e._interface != "" {
		inter = e._interface
	}
	as := e.asserted
	if as == "" {
		as = "interface"
	}
	if e.concrete == "" {
		return "interface conversion: " + inter + " is nil, not " + as
	}
	if e.missingMethod == "" {
		return "interface conversion: " + inter + " is " + e.concrete + ", not " + as
	}
	return "interface conversion: " + e.concrete + " is not " + as + ": missing method " + e.missingMethod
}

type Func struct{}

func (f *Func) Name() string                      { return "" }
func (f *Func) Entry() uintptr                    { return 0 }
func (f *Func) FileLine(pc uintptr) (string, int) { _ = pc; return "", 0 }
func FuncForPC(pc uintptr) *Func                  { _ = pc; return nil }
func Caller(skip int) (uintptr, string, int, bool) {
	_ = skip
	return 0, "", 0, false
}
func Callers(skip int, pc []uintptr) int {
	_ = skip
	_ = pc
	return 0
}

type Frame struct {
	PC       uintptr
	Func     *Func
	Function string
	File     string
	Line     int
	Entry    uintptr
}
type Frames struct{}

func CallersFrames(callers []uintptr) *Frames { _ = callers; return &Frames{} }
func (ci *Frames) Next() (Frame, bool)        { return Frame{}, false }
func Stack(buf []byte, all bool) int {
	_ = buf
	_ = all
	return 0
}
func SetCgoTraceback(version int, traceback, context, symbolizer unsafe.Pointer) {
	_ = version
	_ = traceback
	_ = context
	_ = symbolizer
}

type Cleanup struct{}

func (c Cleanup) Stop() {}
func AddCleanup[T any, S any](ptr *T, cleanup func(S), arg S) Cleanup {
	_ = ptr
	_ = cleanup
	_ = arg
	return Cleanup{}
}

type MemStats struct {
	Alloc        uint64
	TotalAlloc   uint64
	Sys          uint64
	Lookups      uint64
	Mallocs      uint64
	Frees        uint64
	HeapAlloc    uint64
	HeapSys      uint64
	HeapIdle     uint64
	HeapInuse    uint64
	HeapReleased uint64
	HeapObjects  uint64
	NumGC        uint32
}

func ReadMemStats(m *MemStats) {
	if m == nil {
		return
	}
	live := rtMemStatsLiveBytes()
	sys := rtMemStatsHeapSys()
	mallocs := rtMemStatsMallocs()
	frees := rtMemStatsFrees()
	m.Alloc = live
	m.TotalAlloc = rtMemStatsBytes()
	m.Sys = sys
	m.Mallocs = mallocs
	m.Frees = frees
	m.HeapAlloc = live
	m.HeapSys = sys
	m.HeapInuse = live
	if sys > live {
		m.HeapIdle = sys - live
	} else {
		m.HeapIdle = 0
	}
	if mallocs > frees {
		m.HeapObjects = mallocs - frees
	} else {
		m.HeapObjects = 0
	}
	m.NumGC = uint32(rtGCCycles())
}
`, spec.GOOS, spec.GOARCH, rtGoVer, goroot)
	return &PackageFiles{
		ImportPath: "runtime",
		Dir:        "<llgo2/runtime-freestanding>",
		IsStd:      true,
		GoVersion:  goVer,
		Sources: []frontend.SourceFile{
			{Name: "<llgo2/runtime-freestanding>/runtime.go", Src: src},
		},
		Imports: nil,
	}
}

// llgo2RuntimeCgoPackage returns llgo2's minimal "runtime/cgo" overlay package.
func llgo2RuntimeCgoPackage(goVer string) *PackageFiles {
	data, err := runtimeCgoOverlayFS.ReadFile("overlays/runtime_cgo/cgo.go")
	if err != nil {
		panic("driver: failed to read embedded runtime/cgo overlay: " + err.Error())
	}
	return &PackageFiles{
		ImportPath: "runtime/cgo",
		Dir:        "<llgo2/runtime/cgo>",
		IsStd:      true,
		GoVersion:  goVer,
		Sources: []frontend.SourceFile{
			{Name: "<llgo2/runtime/cgo>/cgo.go", Src: string(data)},
		},
		Imports: []string{"sync"},
	}
}

func detectGorootVersion(goroot, fallback string) string {
	if goroot != "" {
		if data, err := os.ReadFile(filepath.Join(goroot, "VERSION")); err == nil {
			line := strings.TrimSpace(strings.SplitN(string(data), "\n", 2)[0])
			if line != "" {
				return line
			}
		}
	}
	if fallback != "" {
		if strings.HasPrefix(fallback, "go") {
			return fallback
		}
		return "go" + fallback
	}
	return "go1.27"
}

func llgo2PluginPackage(goVer string) *PackageFiles {
	data, err := pluginOverlayFS.ReadFile("overlays/plugin/plugin.go")
	if err != nil {
		panic("driver: failed to read embedded plugin overlay: " + err.Error())
	}
	return &PackageFiles{
		ImportPath: "plugin",
		Dir:        "<llgo2/plugin>",
		IsStd:      true,
		GoVersion:  goVer,
		Sources: []frontend.SourceFile{
			{Name: "<llgo2/plugin>/plugin.go", Src: string(data)},
		},
		Imports: []string{"errors", "unsafe"},
	}
}
