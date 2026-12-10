package llvm_test

import (
	"bytes"
	"debug/elf"
	"debug/macho"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/backend/llvm"
	"github.com/xgo-dev/llgo2/backend/obj"
	"github.com/xgo-dev/llgo2/driver"
	"github.com/xgo-dev/llgo2/target"
)

func TestM41Wave4SanitizersAndExternalPCLN(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("Wave 4 sanitizer & native external .pcln tests require darwin/linux")
	}
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}

	t.Run("race_clean", func(t *testing.T) {
		modDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module m41raceclean\n\ngo 1.25\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		const src = `package main

import (
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
)

func main() {
	runtime.GOMAXPROCS(4)
	var mu sync.Mutex
	var wg sync.WaitGroup
	var atom atomic.Int64
	shared := 0
	ch := make(chan int, 8)

	for g := 0; g < 8; g++ {
		wg.Add(1)
		id := g
		go func() {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				mu.Lock()
				shared += id + 1
				mu.Unlock()
				atom.Add(1)
			}
			ch <- id
		}()
	}
	wg.Wait()
	close(ch)
	sumIDs := 0
	for v := range ch {
		sumIDs += v
	}
	runtime.GC()
	if shared != 3600 || atom.Load() != 800 || sumIDs != 28 {
		panic(fmt.Sprintf("mismatch shared=%d atom=%d sumIDs=%d", shared, atom.Load(), sumIDs))
	}
	fmt.Println("M41_RACE_CLEAN_OK")
}
`
		if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
		be, err := llvm.New(spec, backend.OptO0, false)
		if err != nil {
			t.Fatal(err)
		}
		defer be.Close()
		bin := filepath.Join(t.TempDir(), "race_clean")
		if _, err := driver.BuildModule(driver.BuildModuleRequest{
			ModuleDir:  modDir,
			EntryPkg:   ".",
			GOROOT:     runtime.GOROOT(),
			Target:     spec,
			Backend:    be,
			Opts:       backend.Options{OptLevel: backend.OptO0, EmitObject: true, Sanitizer: "thread"},
			CacheDir:   sharedTestCacheDir(t),
			RuntimeC:   filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c"),
			OutputPath: bin,
		}); err != nil {
			t.Fatalf("BuildModule(-race clean): %v", err)
		}
		cmd := exec.Command(bin)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("race_clean run failed: %v\n%s", err, string(out))
		}
		if !strings.Contains(string(out), "M41_RACE_CLEAN_OK") || strings.Contains(string(out), "WARNING: ThreadSanitizer") {
			t.Fatalf("unexpected race_clean output:\n%s", string(out))
		}
	})

	t.Run("race_detect", func(t *testing.T) {
		modDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module m41racedetect\n\ngo 1.25\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		const src = `package main

import (
	"runtime"
	"sync"
	"sync/atomic"
)

type box struct {
	v int
}

//go:noinline
func bump(b *box) {
	for i := 0; i < 50000; i++ {
		b.v++
	}
}

func main() {
	runtime.GOMAXPROCS(4)
	b := &box{}
	var arrived atomic.Int32
	var wg sync.WaitGroup
	wg.Add(2)
	for g := 0; g < 2; g++ {
		go func() {
			defer wg.Done()
			// Spin-rendezvous without yielding so both goroutines are guaranteed
			// to execute concurrently on two distinct OS threads under TSan
			// (avoiding both completing sequentially on M0 before M1 wakes up).
			arrived.Add(1)
			for spins := 0; arrived.Load() < 2 && spins < 50000000; spins++ {
			}
			bump(b)
		}()
	}
	wg.Wait()
	println(b.v)
}
`
		if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
		be, err := llvm.New(spec, backend.OptO0, false)
		if err != nil {
			t.Fatal(err)
		}
		defer be.Close()
		bin := filepath.Join(t.TempDir(), "race_detect")
		if _, err := driver.BuildModule(driver.BuildModuleRequest{
			ModuleDir:  modDir,
			EntryPkg:   ".",
			GOROOT:     runtime.GOROOT(),
			Target:     spec,
			Backend:    be,
			Opts:       backend.Options{OptLevel: backend.OptO0, EmitObject: true, Sanitizer: "thread"},
			CacheDir:   sharedTestCacheDir(t),
			RuntimeC:   filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c"),
			OutputPath: bin,
		}); err != nil {
			t.Fatalf("BuildModule(-race detect): %v", err)
		}
		cmd := exec.Command(bin)
		cmd.Env = append(os.Environ(), "TSAN_OPTIONS=halt_on_error=1:exitcode=66")
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("expected TSan to detect intentional data race, but exited 0:\n%s", string(out))
		}
		if !strings.Contains(string(out), "ThreadSanitizer") {
			t.Fatalf("expected ThreadSanitizer report, got err=%v:\n%s", err, string(out))
		}
	})

	t.Run("asan_clean_and_detect", func(t *testing.T) {
		modDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module m41asan\n\ngo 1.25\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		const src = `package main

import (
	"fmt"
	"os"
	"unsafe"
)

//go:noinline
func triggerStackOOB() byte {
	var arr [16]byte
	arr[0] = 7
	p := (*byte)(unsafe.Add(unsafe.Pointer(&arr[0]), 24))
	*p = 42
	return *p
}

func main() {
	m := map[string]int{"a": 10, "b": 32}
	if m["a"]+m["b"] != 42 {
		panic("map mismatch")
	}
	if len(os.Args) > 1 && os.Args[1] == "oob" {
		println(triggerStackOOB())
	}
	fmt.Println("M41_ASAN_CLEAN_OK")
}
`
		if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
		be, err := llvm.New(spec, backend.OptO0, false)
		if err != nil {
			t.Fatal(err)
		}
		defer be.Close()
		bin := filepath.Join(t.TempDir(), "asan_prog")
		if _, err := driver.BuildModule(driver.BuildModuleRequest{
			ModuleDir:  modDir,
			EntryPkg:   ".",
			GOROOT:     runtime.GOROOT(),
			Target:     spec,
			Backend:    be,
			Opts:       backend.Options{OptLevel: backend.OptO0, EmitObject: true, Sanitizer: "address"},
			CacheDir:   sharedTestCacheDir(t),
			RuntimeC:   filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c"),
			OutputPath: bin,
		}); err != nil {
			t.Fatalf("BuildModule(-asan): %v", err)
		}
		cleanOut, err := exec.Command(bin).CombinedOutput()
		if err != nil || !strings.Contains(string(cleanOut), "M41_ASAN_CLEAN_OK") {
			t.Fatalf("asan clean run failed: err=%v\n%s", err, string(cleanOut))
		}
		oobCmd := exec.Command(bin, "oob")
		oobCmd.Env = append(os.Environ(), "ASAN_OPTIONS=detect_leaks=0")
		oobOut, err := oobCmd.CombinedOutput()
		if err == nil {
			t.Fatalf("expected ASan to catch stack buffer overflow, but exited 0:\n%s", string(oobOut))
		}
		if !strings.Contains(string(oobOut), "AddressSanitizer") {
			t.Fatalf("expected AddressSanitizer report, got err=%v:\n%s", err, string(oobOut))
		}
	})

	t.Run("external_native_pcln_sidecar", func(t *testing.T) {
		modDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module m41extpcln\n\ngo 1.25\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		const src = `package main

import (
	"fmt"
	"runtime"
)

//go:noinline
func helperLeaf() (string, string, int) {
	pc, file, line, ok := runtime.Caller(0)
	if !ok {
		return "none", "", 0
	}
	fn := runtime.FuncForPC(pc)
	name := ""
	if fn != nil {
		name = fn.Name()
	}
	return name, file, line
}

func main() {
	name, file, line := helperLeaf()
	fmt.Printf("FRAME name=%s file=%s line=%d\n", name, file, line)
}
`
		if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
		be, err := llvm.New(spec, backend.OptO3, true)
		if err != nil {
			t.Fatal(err)
		}
		defer be.Close()
		binDir := t.TempDir()
		bin := filepath.Join(binDir, "extpcln_bin")
		if _, err := driver.BuildModule(driver.BuildModuleRequest{
			ModuleDir:   modDir,
			EntryPkg:    ".",
			GOROOT:      runtime.GOROOT(),
			Target:      spec,
			Backend:     be,
			Opts:        backend.Options{OptLevel: backend.OptO3, EmitObject: true},
			PclntabMode: "external",
			CacheDir:    sharedTestCacheDir(t),
			RuntimeC:    filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c"),
			OutputPath:  bin,
		}); err != nil {
			t.Fatalf("BuildModule(-pclntab=external): %v", err)
		}

		// 1. Verify no embedded pclntab section in executable.
		if runtime.GOOS == "darwin" {
			mf, err := macho.Open(bin)
			if err != nil {
				t.Fatal(err)
			}
			if sec := mf.Section("__llgo2_pcln"); sec != nil {
				mf.Close()
				t.Fatalf("expected lean binary without embedded __llgo2_pcln section")
			}
			mf.Close()
		} else if runtime.GOOS == "linux" {
			ef, err := elf.Open(bin)
			if err != nil {
				t.Fatal(err)
			}
			if sec := ef.Section("llgo2_pcln"); sec != nil {
				ef.Close()
				t.Fatalf("expected lean binary without embedded llgo2_pcln section")
			}
			ef.Close()
		}

		// 2. Verify sidecar file exists and has LLGO2EP1 magic.
		sidecar := bin + ".pcln"
		raw, err := os.ReadFile(sidecar)
		if err != nil {
			t.Fatalf("expected external sidecar %s: %v", sidecar, err)
		}
		if !bytes.HasPrefix(raw, []byte(obj.ExternalPCLNMagic)) {
			t.Fatalf("unexpected sidecar magic (len=%d)", len(raw))
		}

		// 3. Default auto-discovery of <exe>.pcln resolves exact func + main.go:10.
		out, err := exec.Command(bin).CombinedOutput()
		if err != nil {
			t.Fatalf("run with sidecar failed: %v\n%s", err, string(out))
		}
		sOut := string(out)
		if !strings.Contains(sOut, "helperLeaf") || !strings.Contains(sOut, "main.go") || !strings.Contains(sOut, "line=10") {
			t.Fatalf("expected exact external pclntab symbolization (helperLeaf, main.go, line=10), got:\n%s", sOut)
		}

		// 4. Relocated sidecar via LLGO2_PCLN_PATH works even after removing default <exe>.pcln.
		altSidecar := filepath.Join(t.TempDir(), "moved.pcln")
		if err := os.Rename(sidecar, altSidecar); err != nil {
			t.Fatal(err)
		}
		cmdEnv := exec.Command(bin)
		cmdEnv.Env = append(os.Environ(), "LLGO2_PCLN_PATH="+altSidecar)
		outEnv, err := cmdEnv.CombinedOutput()
		if err != nil || !strings.Contains(string(outEnv), "line=10") || !strings.Contains(string(outEnv), "helperLeaf") {
			t.Fatalf("run with LLGO2_PCLN_PATH failed: err=%v\n%s", err, string(outEnv))
		}

		// 5. Missing sidecar degrades gracefully without crash.
		outNoSidecar, err := exec.Command(bin).CombinedOutput()
		if err != nil || !strings.Contains(string(outNoSidecar), "FRAME ") {
			t.Fatalf("run without sidecar failed: err=%v\n%s", err, string(outNoSidecar))
		}

		// 6. -pclntab=none produces neither embedded pclntab nor .pcln sidecar.
		binNone := filepath.Join(binDir, "nopcln_bin")
		if _, err := driver.BuildModule(driver.BuildModuleRequest{
			ModuleDir:   modDir,
			EntryPkg:    ".",
			GOROOT:      runtime.GOROOT(),
			Target:      spec,
			Backend:     be,
			Opts:        backend.Options{OptLevel: backend.OptO3, EmitObject: true},
			PclntabMode: "none",
			CacheDir:    sharedTestCacheDir(t),
			RuntimeC:    filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c"),
			OutputPath:  binNone,
		}); err != nil {
			t.Fatalf("BuildModule(-pclntab=none): %v", err)
		}
		if _, serr := os.Stat(binNone + ".pcln"); serr == nil {
			t.Fatalf("expected no .pcln sidecar for -pclntab=none")
		}
		if outNone, err := exec.Command(binNone).CombinedOutput(); err != nil || !strings.Contains(string(outNone), "FRAME ") {
			t.Fatalf("run -pclntab=none failed: err=%v\n%s", err, string(outNone))
		}
	})

	t.Run("c_shared_and_c_archive_host_call", func(t *testing.T) {
		modDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module m41clib\n\ngo 1.25\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		const goSrc = `package main

import "C"

//export GoAdd
func GoAdd(a, b int64) int64 {
	return a + b
}

func main() {}
`
		if err := os.WriteFile(filepath.Join(modDir, "lib.go"), []byte(goSrc), 0o644); err != nil {
			t.Fatal(err)
		}
		const cHost = `#include <stdint.h>
#include <stdio.h>
extern int64_t GoAdd(int64_t a, int64_t b);
int main(void) {
    int64_t r = GoAdd(19, 23);
    printf("GOADD=%lld\n", (long long)r);
    return r == 42 ? 0 : 1;
}
`
		workDir := t.TempDir()
		cPath := filepath.Join(workDir, "host.c")
		if err := os.WriteFile(cPath, []byte(cHost), 0o644); err != nil {
			t.Fatal(err)
		}

		be, err := llvm.New(spec, backend.OptO2, true)
		if err != nil {
			t.Fatal(err)
		}
		defer be.Close()

		// 1. c-archive
		arcPath := filepath.Join(workDir, "libm41.a")
		if _, err := driver.BuildModule(driver.BuildModuleRequest{
			ModuleDir:  modDir,
			EntryPkg:   ".",
			GOROOT:     runtime.GOROOT(),
			Target:     spec,
			Backend:    be,
			BuildMode:  "c-archive",
			Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true},
			CacheDir:   sharedTestCacheDir(t),
			RuntimeC:   filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c"),
			OutputPath: arcPath,
		}); err != nil {
			t.Fatalf("BuildModule(c-archive): %v", err)
		}
		arcHostBin := filepath.Join(workDir, "host_arc")
		linkArgs := []string{cPath, arcPath, "-lm", "-lpthread", "-o", arcHostBin}
		if runtime.GOOS == "darwin" {
			linkArgs = append(linkArgs, "-lresolv")
		} else if runtime.GOOS == "linux" {
			linkArgs = append(linkArgs, "-ldl")
		}
		if out, err := exec.Command("clang", linkArgs...).CombinedOutput(); err != nil {
			t.Fatalf("link c-archive host failed: %v\n%s", err, string(out))
		}
		if out, err := exec.Command(arcHostBin).CombinedOutput(); err != nil || !strings.Contains(string(out), "GOADD=42") {
			t.Fatalf("run c-archive host failed: err=%v\n%s", err, string(out))
		}

		// 2. c-shared
		shExt := ".so"
		if runtime.GOOS == "darwin" {
			shExt = ".dylib"
		}
		shPath := filepath.Join(workDir, "libm41"+shExt)
		if _, err := driver.BuildModule(driver.BuildModuleRequest{
			ModuleDir:  modDir,
			EntryPkg:   ".",
			GOROOT:     runtime.GOROOT(),
			Target:     spec,
			Backend:    be,
			BuildMode:  "c-shared",
			Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true},
			CacheDir:   sharedTestCacheDir(t),
			RuntimeC:   filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c"),
			OutputPath: shPath,
		}); err != nil {
			t.Fatalf("BuildModule(c-shared): %v", err)
		}
		shHostBin := filepath.Join(workDir, "host_sh")
		shLinkArgs := []string{cPath, shPath, "-Wl,-rpath," + workDir, "-o", shHostBin}
		if out, err := exec.Command("clang", shLinkArgs...).CombinedOutput(); err != nil {
			t.Fatalf("link c-shared host failed: %v\n%s", err, string(out))
		}
		if out, err := exec.Command(shHostBin).CombinedOutput(); err != nil || !strings.Contains(string(out), "GOADD=42") {
			t.Fatalf("run c-shared host failed: err=%v\n%s", err, string(out))
		}
	})
}
