//go:build llgo2_llvm

package llvm_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/backend/kova"
	"github.com/xgo-dev/llgo2/backend/llvm"
	"github.com/xgo-dev/llgo2/driver"
	"github.com/xgo-dev/llgo2/target"
)

// TestM50CgoUnwindFenceAcrossNoUnwindTableDylib verifies that Go panic/recover
// and runtime.Goexit cleanly cross C/C++ shared libraries compiled with zero
// unwind tables (-fno-unwind-tables -fno-asynchronous-unwind-tables -fomit-frame-pointer,
// matching Alpine Linux musl libc bsearch/qsort) as well as C++ noexcept frames,
// on both LLVM -O2 and Kova -O2 backends, while keeping pure-Go code 100% on
// Zero-Cost DWARF EH (invoke/landingpad).
func TestM50CgoUnwindFenceAcrossNoUnwindTableDylib(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("DWARF EH C-boundary unwind fence test targets darwin/linux")
	}
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}

	tmp := t.TempDir()
	libExt := ".so"
	if runtime.GOOS == "darwin" {
		libExt = ".dylib"
	}

	// 1. Build musl-style bsearch/qsort shared library with ZERO unwind tables.
	cSrc := filepath.Join(tmp, "musl_nofde.c")
	if err := os.WriteFile(cSrc, []byte(`
#include <stddef.h>
void *musl_bsearch(const void *key, const void *base, size_t nel, size_t width,
                   int (*cmp)(const void *, const void *)) {
    void *try_;
    int sign;
    while (nel > 0) {
        try_ = (char *)base + width * (nel / 2);
        sign = cmp(key, try_);
        if (sign < 0) {
            nel /= 2;
        } else if (sign > 0) {
            base = (char *)try_ + width;
            nel -= nel / 2 + 1;
        } else {
            return try_;
        }
    }
    return NULL;
}
void musl_qsort_like(void *base, size_t nel, size_t width,
                     int (*cmp)(const void *, const void *)) {
    char *b = (char *)base;
    for (size_t i = 0; i + 1 < nel; i++) {
        (void)cmp(b + i * width, b + (i + 1) * width);
    }
}
`), 0o644); err != nil {
		t.Fatal(err)
	}
	libNoFDE := filepath.Join(tmp, "libmusl_nofde"+libExt)
	ccArgs := []string{
		"-shared", "-O2", "-fPIC",
		"-fno-unwind-tables", "-fno-asynchronous-unwind-tables", "-fno-exceptions", "-fomit-frame-pointer",
		"-o", libNoFDE, cSrc,
	}
	if runtime.GOOS == "darwin" {
		ccArgs = append([]string{"-install_name", "@rpath/libmusl_nofde.dylib"}, ccArgs...)
	}
	if out, err := exec.Command("clang", ccArgs...).CombinedOutput(); err != nil {
		t.Fatalf("clang build libmusl_nofde failed: %v\n%s", err, string(out))
	}

	// 2. Build a C++ noexcept shared library.
	cxxSrc := filepath.Join(tmp, "noexcept_cb.cc")
	if err := os.WriteFile(cxxSrc, []byte(`
extern "C" int call_noexcept_cb(int x, void (*cb)(void)) noexcept {
    volatile int y = x + 10;
    cb();
    return y * 2;
}
`), 0o644); err != nil {
		t.Fatal(err)
	}
	libNoExcept := filepath.Join(tmp, "libnoexcept_cb"+libExt)
	cxxArgs := []string{"-shared", "-O2", "-fPIC", "-o", libNoExcept, cxxSrc}
	if runtime.GOOS == "darwin" {
		cxxArgs = append([]string{"-install_name", "@rpath/libnoexcept_cb.dylib"}, cxxArgs...)
	}
	if out, err := exec.Command("clang++", cxxArgs...).CombinedOutput(); err != nil {
		t.Fatalf("clang++ build libnoexcept_cb failed: %v\n%s", err, string(out))
	}

	modDir := filepath.Join(tmp, "app")
	if err := os.MkdirAll(modDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module example.com/m50fence\n\ngo 1.25\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mainSrc := strings.ReplaceAll(`package main

/*
#cgo LDFLAGS: -L__LIBDIR__ -Wl,-rpath,__LIBDIR__ -lmusl_nofde -lnoexcept_cb
#include <stddef.h>

extern void *musl_bsearch(const void *key, const void *base, size_t nel, size_t width,
                          int (*cmp)(const void *, const void *));
extern void musl_qsort_like(void *base, size_t nel, size_t width,
                            int (*cmp)(const void *, const void *));
extern int call_noexcept_cb(int x, void (*cb)(void));

extern int goCmpPanic(void *a, void *b);
extern int goCmpNested(void *a, void *b);
extern int goCmpNormal(void *a, void *b);
extern int goCmpGoexit(void *a, void *b);
extern void goNoExceptPanic(void);

static void *run_bsearch_panic(int *key, int *arr, size_t n) {
	return musl_bsearch(key, arr, n, sizeof(int), (int (*)(const void*, const void*))goCmpPanic);
}
static void *run_bsearch_nested(int *key, int *arr, size_t n) {
	return musl_bsearch(key, arr, n, sizeof(int), (int (*)(const void*, const void*))goCmpNested);
}
static void run_qsort_panic(int *arr, size_t n) {
	musl_qsort_like(arr, n, sizeof(int), (int (*)(const void*, const void*))goCmpPanic);
}
static void *run_bsearch_normal(int *key, int *arr, size_t n) {
	return musl_bsearch(key, arr, n, sizeof(int), (int (*)(const void*, const void*))goCmpNormal);
}
static void *run_bsearch_goexit(int *key, int *arr, size_t n) {
	return musl_bsearch(key, arr, n, sizeof(int), (int (*)(const void*, const void*))goCmpGoexit);
}
static int run_noexcept(int x) {
	return call_noexcept_cb(x, goNoExceptPanic);
}
*/
import "C"

import (
	"fmt"
	"runtime"
	"unsafe"
)

var innerDefers int

//export goCmpPanic
func goCmpPanic(a, b unsafe.Pointer) C.int {
	defer func() { innerDefers++ }()
	panic("boom-musl-nofde")
}

//export goCmpNested
func goCmpNested(a, b unsafe.Pointer) C.int {
	defer func() { innerDefers++ }()
	arr := [3]C.int{3, 2, 1}
	C.run_qsort_panic(&arr[0], 3)
	return 0
}

//export goCmpNormal
func goCmpNormal(a, b unsafe.Pointer) C.int {
	ka, kb := *(*C.int)(a), *(*C.int)(b)
	if ka < kb {
		return -1
	}
	if ka > kb {
		return 1
	}
	return 0
}

//export goCmpGoexit
func goCmpGoexit(a, b unsafe.Pointer) C.int {
	defer func() { innerDefers++ }()
	runtime.Goexit()
	return 0
}

//export goNoExceptPanic
func goNoExceptPanic() {
	defer func() { innerDefers++ }()
	panic("boom-cxx-noexcept")
}

func checkHealthy() {
	runtime.GC()
	ch := make(chan int, 1)
	go func() { ch <- 777 }()
	if <-ch != 777 {
		panic("post-recover goroutine unhealthy")
	}
}

//go:noinline
func testBsearch(seed int) (rec any, guard int) {
	g := seed*1000 + 111
	defer func() {
		if r := recover(); r != nil {
			rec = r
			guard = g
		}
	}()
	arr := [5]C.int{10, 20, 30, 40, 50}
	k := C.int(30)
	_ = C.run_bsearch_panic(&k, &arr[0], 5)
	return nil, -1
}

//go:noinline
func testNested(seed int) (rec any, guard int) {
	g := seed*1000 + 222
	defer func() {
		if r := recover(); r != nil {
			rec = r
			guard = g
		}
	}()
	arr := [5]C.int{10, 20, 30, 40, 50}
	k := C.int(30)
	_ = C.run_bsearch_nested(&k, &arr[0], 5)
	return nil, -1
}

//go:noinline
func testNoExcept(seed int) (rec any, guard int) {
	g := seed*1000 + 333
	defer func() {
		if r := recover(); r != nil {
			rec = r
			guard = g
		}
	}()
	_ = C.run_noexcept(C.int(seed))
	return nil, -1
}

//go:noinline
func testOuterDeferNormal() (rec any, found int) {
	defer func() {
		arr := [5]C.int{10, 20, 30, 40, 50}
		k := C.int(40)
		if p := C.run_bsearch_normal(&k, &arr[0], 5); p != nil {
			found = int(*(*C.int)(p))
		}
		rec = recover()
	}()
	panic("outer-panic-preserved")
}

func testGoexit() bool {
	done := make(chan bool, 1)
	outer := false
	go func() {
		defer func() {
			outer = true
			done <- true
		}()
		arr := [5]C.int{10, 20, 30, 40, 50}
		k := C.int(30)
		_ = C.run_bsearch_goexit(&k, &arr[0], 5)
		done <- false
	}()
	return <-done && outer
}

func main() {
	innerDefers = 0
	if r, g := testBsearch(42); r != "boom-musl-nofde" || g != 42111 || innerDefers != 1 {
		panic(fmt.Sprintf("bsearch mismatch: r=%v g=%d inner=%d", r, g, innerDefers))
	}
	checkHealthy()

	innerDefers = 0
	if r, g := testNested(42); r != "boom-musl-nofde" || g != 42222 || innerDefers != 2 {
		panic(fmt.Sprintf("nested mismatch: r=%v g=%d inner=%d", r, g, innerDefers))
	}
	checkHealthy()

	innerDefers = 0
	if r, g := testNoExcept(42); r != "boom-cxx-noexcept" || g != 42333 || innerDefers != 1 {
		panic(fmt.Sprintf("noexcept mismatch: r=%v g=%d inner=%d", r, g, innerDefers))
	}
	checkHealthy()

	if r, f := testOuterDeferNormal(); r != "outer-panic-preserved" || f != 40 {
		panic(fmt.Sprintf("outerDeferNormal mismatch: r=%v f=%d", r, f))
	}
	checkHealthy()

	innerDefers = 0
	if !testGoexit() || innerDefers != 1 {
		panic(fmt.Sprintf("goexit mismatch: inner=%d", innerDefers))
	}
	checkHealthy()

	fmt.Println("M50_CGO_UNWIND_FENCE_OK")
}
`, "__LIBDIR__", tmp)
	if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(mainSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	runBackend := func(t *testing.T, name string, be backend.Backend) {
		t.Helper()
		defer be.Close()
		bin := filepath.Join(t.TempDir(), "m50_"+name)
		if _, err := driver.BuildModule(driver.BuildModuleRequest{
			ModuleDir:  modDir,
			EntryPkg:   ".",
			GOROOT:     runtime.GOROOT(),
			Target:     spec,
			Backend:    be,
			Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true},
			CacheDir:   sharedTestCacheDir(t),
			RuntimeC:   filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c"),
			OutputPath: bin,
		}); err != nil {
			t.Fatalf("BuildModule(%s): %v", name, err)
		}
		out, err := exec.Command(bin).CombinedOutput()
		if err != nil || !strings.Contains(string(out), "M50_CGO_UNWIND_FENCE_OK") {
			t.Fatalf("m50_%s failed: err=%v\n%s", name, err, string(out))
		}
	}

	t.Run("llvm_O2", func(t *testing.T) {
		be, err := llvm.New(spec, backend.OptO2, false)
		if err != nil {
			t.Fatal(err)
		}
		runBackend(t, "llvm_O2", be)
	})

	t.Run("kova_O2", func(t *testing.T) {
		if _, err := exec.LookPath("kova"); err != nil {
			home, _ := os.UserHomeDir()
			if _, e1 := os.Stat(filepath.Join(home, ".local", "lib", "libkova.dylib")); e1 != nil {
				if _, e2 := os.Stat(filepath.Join(home, ".local", "lib", "libkova.so")); e2 != nil {
					t.Skip("kova toolchain not installed")
				}
			}
		}
		runBackend(t, "kova_O2", kova.New(spec))
	})
}
