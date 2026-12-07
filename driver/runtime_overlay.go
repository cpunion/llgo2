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
