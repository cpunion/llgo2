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

	// 1. Build musl-style bsearch/qsort shared library with ZERO unwind tables
	// (plus a broken-FP callback trampoline that clobbers the frame pointer).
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
	// Also assemble a zero-CFI, zero-FP function to verify uncaught stack traces
	// bridge cleanly across clobbered-FP foreign frames without truncation.
	asmSrc := filepath.Join(tmp, "broken_fp.S")
	var asmCode string
	switch runtime.GOARCH {
	case "arm64":
		sym := "call_broken_fp"
		if runtime.GOOS == "darwin" {
			sym = "_call_broken_fp"
		}
		asmCode = ".text\n.globl " + sym + "\n.p2align 2\n" + sym + ":\n" +
			"  sub sp, sp, #32\n" +
			"  stp x29, x30, [sp, #16]\n" +
			"  mov x29, #0\n" +
			"  blr x0\n" +
			"  ldp x29, x30, [sp, #16]\n" +
			"  add sp, sp, #32\n" +
			"  ret\n"
	case "amd64":
		sym := "call_broken_fp"
		if runtime.GOOS == "darwin" {
			sym = "_call_broken_fp"
		}
		asmCode = ".text\n.globl " + sym + "\n.p2align 4\n" + sym + ":\n" +
			"  pushq %rbp\n" +
			"  xorq %rbp, %rbp\n" +
			"  callq *%rdi\n" +
			"  popq %rbp\n" +
			"  retq\n"
	}
	libNoFDE := filepath.Join(tmp, "libmusl_nofde"+libExt)
	ccArgs := []string{
		"-shared", "-O2", "-fPIC",
		"-fno-unwind-tables", "-fno-asynchronous-unwind-tables", "-fno-exceptions", "-fomit-frame-pointer",
		"-o", libNoFDE, cSrc,
	}
	if asmCode != "" {
		if err := os.WriteFile(asmSrc, []byte(asmCode), 0o644); err != nil {
			t.Fatal(err)
		}
		ccArgs = append(ccArgs, asmSrc)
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
extern void call_broken_fp(void (*cb)(void));
extern int call_noexcept_cb(int x, void (*cb)(void));

extern int goCmpPanic(void *a, void *b);
extern int goCmpNested(void *a, void *b);
extern int goCmpNormal(void *a, void *b);
extern int goCmpStack(void *a, void *b);
extern int goCmpGoexit(void *a, void *b);
extern void goNoExceptPanic(void);
extern void goBrokenFPPanic(void);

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
static void *run_bsearch_stack(int *key, int *arr, size_t n) {
	return musl_bsearch(key, arr, n, sizeof(int), (int (*)(const void*, const void*))goCmpStack);
}
static void *run_bsearch_goexit(int *key, int *arr, size_t n) {
	return musl_bsearch(key, arr, n, sizeof(int), (int (*)(const void*, const void*))goCmpGoexit);
}
static int run_noexcept(int x) {
	return call_noexcept_cb(x, goNoExceptPanic);
}
static void run_broken_fp(void) {
	call_broken_fp(goBrokenFPPanic);
}
*/
import "C"

import (
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
	"unsafe"
)

var innerDefers int
var capturedStack string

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

//export goCmpStack
func goCmpStack(a, b unsafe.Pointer) C.int {
	if capturedStack == "" {
		capturedStack = string(debug.Stack())
	}
	return goCmpNormal(a, b)
}

//export goBrokenFPPanic
func goBrokenFPPanic() {
	panic("boom-broken-fp-uncaught")
}

//go:noinline
func testStackInside() string {
	capturedStack = ""
	arr := [5]C.int{10, 20, 30, 40, 50}
	k := C.int(30)
	_ = C.run_bsearch_stack(&k, &arr[0], 5)
	return capturedStack
}

//go:noinline
func testBrokenFPUncaught() {
	C.run_broken_fp()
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
	if len(os.Args) > 1 && os.Args[1] == "uncaught_broken_fp" {
		testBrokenFPUncaught()
		return
	}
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

	stk := testStackInside()
	for _, want := range []string{"main.goCmpStack", "main.testStackInside", "main.main"} {
		if !strings.Contains(stk, want) {
			panic(fmt.Sprintf("stack inside callback missing %q:\n%s", want, stk))
		}
	}
	for _, bad := range []string{"rtCgoCallbackTramp", "crosscall2", "_cgoexp_"} {
		if strings.Contains(stk, bad) {
			panic(fmt.Sprintf("stack inside callback leaked internal frame %q:\n%s", bad, stk))
		}
	}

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
		if asmCode != "" {
			uout, uerr := exec.Command(bin, "uncaught_broken_fp").CombinedOutput()
			if uerr == nil {
				t.Fatalf("m50_%s uncaught_broken_fp unexpectedly succeeded:\n%s", name, string(uout))
			}
			ustr := string(uout)
			for _, want := range []string{"panic: boom-broken-fp-uncaught", "main.goBrokenFPPanic", "main.testBrokenFPUncaught", "main.main"} {
				if !strings.Contains(ustr, want) {
					t.Fatalf("m50_%s uncaught_broken_fp trace missing %q:\n%s", name, want, ustr)
				}
			}
			for _, bad := range []string{"rtCgoCallbackTramp", "crosscall2", "_cgoexp_"} {
				if strings.Contains(ustr, bad) {
					t.Fatalf("m50_%s uncaught_broken_fp trace leaked %q:\n%s", name, bad, ustr)
				}
			}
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

// TestM50LinknameCFenceAndAutoProbeZeroOverhead verifies:
//  1. Pure //go:linkname ... C.xxx (zero import "C") across no-.eh_frame,
//     broken-FP asm, and C++ noexcept shared libraries, covering both Go func
//     callbacks passed to C and //go:linkname cb C.cb exported Go functions.
//  2. Auto-probing keeps __llgo2_c_fence_enabled == 0 (zero setjmp overhead!)
//     when all linked C libraries have valid unwind tables and no C++ noexcept,
//     while automatically arming the fence when a no-.eh_frame, mixed no-.cfi
//     asm, or C++ noexcept library is linked.
func TestM50LinknameCFenceAndAutoProbeZeroOverhead(t *testing.T) {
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

	// Build 3 shared libraries:
	//  (a) libnormal_eh: standard C library WITH unwind tables (should keep fence OFF -> 0 setjmp!)
	//  (b) libnofde_ln: -fno-unwind-tables C + zero-.cfi broken-FP asm (should auto-arm fence!)
	//  (c) libnoexcept_ln: C++ noexcept (should auto-arm fence!)
	normalCSrc := filepath.Join(tmp, "normal_eh.c")
	if err := os.WriteFile(normalCSrc, []byte(`
#include <stddef.h>
int add_leaf(int a, int b) { return a + b; }
void *normal_bsearch(const void *key, const void *base, size_t nel, size_t width,
                     int (*cmp)(const void *, const void *)) {
    void *try_;
    int sign;
    while (nel > 0) {
        try_ = (char *)base + width * (nel / 2);
        sign = cmp(key, try_);
        if (sign < 0) nel /= 2;
        else if (sign > 0) { base = (char *)try_ + width; nel -= nel / 2 + 1; }
        else return try_;
    }
    return NULL;
}
`), 0o644); err != nil {
		t.Fatal(err)
	}
	libNormal := filepath.Join(tmp, "libnormal_eh"+libExt)
	normalArgs := []string{"-shared", "-O2", "-fPIC", "-o", libNormal, normalCSrc}
	if runtime.GOOS == "darwin" {
		normalArgs = append([]string{"-install_name", "@rpath/libnormal_eh.dylib"}, normalArgs...)
	}
	if out, err := exec.Command("clang", normalArgs...).CombinedOutput(); err != nil {
		t.Fatalf("clang build libnormal_eh failed: %v\n%s", err, string(out))
	}

	nofdeCSrc := filepath.Join(tmp, "nofde_ln.c")
	if err := os.WriteFile(nofdeCSrc, []byte(`
#include <stddef.h>
void *musl_bsearch(const void *key, const void *base, size_t nel, size_t width,
                   int (*cmp)(const void *, const void *)) {
    void *try_;
    int sign;
    while (nel > 0) {
        try_ = (char *)base + width * (nel / 2);
        sign = cmp(key, try_);
        if (sign < 0) nel /= 2;
        else if (sign > 0) { base = (char *)try_ + width; nel -= nel / 2 + 1; }
        else return try_;
    }
    return NULL;
}
extern void go_linkname_export_cb(void);
void call_exported_go_cb(void) {
    go_linkname_export_cb();
}
`), 0o644); err != nil {
		t.Fatal(err)
	}
	asmSrc := filepath.Join(tmp, "broken_fp_ln.S")
	var asmCode string
	switch runtime.GOARCH {
	case "arm64":
		sym := "call_broken_fp"
		if runtime.GOOS == "darwin" {
			sym = "_call_broken_fp"
		}
		asmCode = ".text\n.globl " + sym + "\n.p2align 2\n" + sym + ":\n" +
			"  sub sp, sp, #32\n  stp x29, x30, [sp, #16]\n  mov x29, #0\n  blr x0\n" +
			"  ldp x29, x30, [sp, #16]\n  add sp, sp, #32\n  ret\n"
	case "amd64":
		sym := "call_broken_fp"
		if runtime.GOOS == "darwin" {
			sym = "_call_broken_fp"
		}
		asmCode = ".text\n.globl " + sym + "\n.p2align 4\n" + sym + ":\n" +
			"  pushq %rbp\n  xorq %rbp, %rbp\n  callq *%rdi\n  popq %rbp\n  retq\n"
	}
	libNoFDE := filepath.Join(tmp, "libnofde_ln"+libExt)
	nofdeArgs := []string{
		"-shared", "-O2", "-fPIC",
		"-fno-unwind-tables", "-fno-asynchronous-unwind-tables", "-fno-exceptions", "-fomit-frame-pointer",
		"-o", libNoFDE, nofdeCSrc,
	}
	if asmCode != "" {
		if err := os.WriteFile(asmSrc, []byte(asmCode), 0o644); err != nil {
			t.Fatal(err)
		}
		nofdeArgs = append(nofdeArgs, asmSrc)
	}
	if runtime.GOOS == "darwin" {
		nofdeArgs = append([]string{"-install_name", "@rpath/libnofde_ln.dylib"}, nofdeArgs...)
		nofdeArgs = append(nofdeArgs, "-Wl,-undefined,dynamic_lookup")
	}
	if out, err := exec.Command("clang", nofdeArgs...).CombinedOutput(); err != nil {
		t.Fatalf("clang build libnofde_ln failed: %v\n%s", err, string(out))
	}

	cxxSrc := filepath.Join(tmp, "noexcept_ln.cc")
	if err := os.WriteFile(cxxSrc, []byte(`
extern "C" int call_noexcept_cb(int x, void (*cb)(void)) noexcept {
    volatile int y = x + 10;
    cb();
    return y * 2;
}
`), 0o644); err != nil {
		t.Fatal(err)
	}
	libNoExcept := filepath.Join(tmp, "libnoexcept_ln"+libExt)
	cxxArgs := []string{"-shared", "-O2", "-fPIC", "-o", libNoExcept, cxxSrc}
	if runtime.GOOS == "darwin" {
		cxxArgs = append([]string{"-install_name", "@rpath/libnoexcept_ln.dylib"}, cxxArgs...)
	}
	if out, err := exec.Command("clang++", cxxArgs...).CombinedOutput(); err != nil {
		t.Fatalf("clang++ build libnoexcept_ln failed: %v\n%s", err, string(out))
	}

	// Optional mixed dylib on Darwin (normal .c + zero-.cfi .S in the same dylib).
	var libMixed string
	if runtime.GOOS == "darwin" && asmCode != "" {
		libMixed = filepath.Join(tmp, "libmixed_eh.dylib")
		mArgs := []string{"-install_name", "@rpath/libmixed_eh.dylib", "-shared", "-O2", "-fPIC", "-o", libMixed, normalCSrc, asmSrc}
		if out, err := exec.Command("clang", mArgs...).CombinedOutput(); err != nil {
			t.Fatalf("clang build libmixed_eh failed: %v\n%s", err, string(out))
		}
	}

	hasKova := func() bool {
		if _, err := exec.LookPath("kova"); err == nil {
			return true
		}
		home, _ := os.UserHomeDir()
		if _, e1 := os.Stat(filepath.Join(home, ".local", "lib", "libkova.dylib")); e1 == nil {
			return true
		}
		if _, e2 := os.Stat(filepath.Join(home, ".local", "lib", "libkova.so")); e2 == nil {
			return true
		}
		return false
	}

	buildAndRun := func(t *testing.T, modDir string, extraLibs []string, runCheck func(t *testing.T, name, bin string)) {
		t.Helper()
		backends := []struct {
			name string
			make func() (backend.Backend, error)
		}{
			{"llvm_O2", func() (backend.Backend, error) { return llvm.New(spec, backend.OptO2, false) }},
		}
		if hasKova() {
			backends = append(backends, struct {
				name string
				make func() (backend.Backend, error)
			}{"kova_O2", func() (backend.Backend, error) { return kova.New(spec), nil }})
		}
		for _, bc := range backends {
			t.Run(bc.name, func(t *testing.T) {
				be, err := bc.make()
				if err != nil {
					t.Fatal(err)
				}
				defer be.Close()
				bin := filepath.Join(t.TempDir(), "bin_"+bc.name)
				if _, err := driver.BuildModule(driver.BuildModuleRequest{
					ModuleDir:  modDir,
					EntryPkg:   ".",
					GOROOT:     runtime.GOROOT(),
					Target:     spec,
					Backend:    be,
					Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true},
					CacheDir:   sharedTestCacheDir(t),
					RuntimeC:   filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c"),
					ExtraLibs:  extraLibs,
					OutputPath: bin,
				}); err != nil {
					t.Fatalf("BuildModule(%s): %v", bc.name, err)
				}
				runCheck(t, bc.name, bin)
			})
		}
	}

	// Subtest 1: Pure //go:linkname ... C.xxx (ZERO import "C"!) across no-FDE + broken-FP + C++ noexcept.
	t.Run("linkname_nofde_and_noexcept", func(t *testing.T) {
		modDir := filepath.Join(tmp, "app_linkname")
		if err := os.MkdirAll(modDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module example.com/m50linkname\n\ngo 1.25\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		src := `package main

import (
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
	"unsafe"
)

//go:linkname cFenceEnabled C.__llgo2_c_fence_enabled
var cFenceEnabled int32

//go:linkname muslBsearch C.musl_bsearch
func muslBsearch(key, base unsafe.Pointer, nel, width uintptr, cmp func(a, b unsafe.Pointer) int32) unsafe.Pointer

//go:linkname callExportedGoCB C.call_exported_go_cb
func callExportedGoCB()

//go:linkname callNoExcept C.call_noexcept_cb
func callNoExcept(x int32, cb func()) int32

//go:linkname callBrokenFP C.call_broken_fp
func callBrokenFP(cb func())

var innerDefers int
var capturedStack string

//go:linkname goLinknameExportCB C.go_linkname_export_cb
func goLinknameExportCB() {
	defer func() { innerDefers++ }()
	panic("boom-linkname-export-cb")
}

func goCmpPanic(a, b unsafe.Pointer) int32 {
	defer func() { innerDefers++ }()
	panic("boom-linkname-musl")
}

func goCmpNormal(a, b unsafe.Pointer) int32 {
	ka, kb := *(*int32)(a), *(*int32)(b)
	if ka < kb {
		return -1
	}
	if ka > kb {
		return 1
	}
	return 0
}

func goCmpStack(a, b unsafe.Pointer) int32 {
	if capturedStack == "" {
		capturedStack = string(debug.Stack())
	}
	return goCmpNormal(a, b)
}

func goCmpGoexit(a, b unsafe.Pointer) int32 {
	defer func() { innerDefers++ }()
	runtime.Goexit()
	return 0
}

func goNoExceptPanic() {
	defer func() { innerDefers++ }()
	panic("boom-linkname-noexcept")
}

func goBrokenFPPanic() {
	panic("boom-linkname-broken-fp")
}

//go:noinline
func testBsearch() (rec any) {
	defer func() { rec = recover() }()
	arr := [5]int32{10, 20, 30, 40, 50}
	k := int32(30)
	_ = muslBsearch(unsafe.Pointer(&k), unsafe.Pointer(&arr[0]), 5, 4, goCmpPanic)
	return nil
}

//go:noinline
func testExportedCB() (rec any) {
	defer func() { rec = recover() }()
	callExportedGoCB()
	return nil
}

//go:noinline
func testNoExcept() (rec any) {
	defer func() { rec = recover() }()
	_ = callNoExcept(42, goNoExceptPanic)
	return nil
}

//go:noinline
func testStackInside() string {
	capturedStack = ""
	arr := [5]int32{10, 20, 30, 40, 50}
	k := int32(30)
	_ = muslBsearch(unsafe.Pointer(&k), unsafe.Pointer(&arr[0]), 5, 4, goCmpStack)
	return capturedStack
}

func testGoexit() bool {
	done := make(chan bool, 1)
	outer := false
	go func() {
		defer func() {
			outer = true
			done <- true
		}()
		arr := [5]int32{10, 20, 30, 40, 50}
		k := int32(30)
		_ = muslBsearch(unsafe.Pointer(&k), unsafe.Pointer(&arr[0]), 5, 4, goCmpGoexit)
		done <- false
	}()
	return <-done && outer
}

//go:noinline
func testBrokenFPUncaught() {
	callBrokenFP(goBrokenFPPanic)
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "uncaught_broken_fp" {
		testBrokenFPUncaught()
		return
	}
	if cFenceEnabled == 0 {
		panic("expected __llgo2_c_fence_enabled == 1 when linking no-FDE/noexcept libs")
	}
	innerDefers = 0
	if r := testBsearch(); r != "boom-linkname-musl" || innerDefers != 1 {
		panic(fmt.Sprintf("bsearch mismatch: r=%v inner=%d", r, innerDefers))
	}
	innerDefers = 0
	if r := testExportedCB(); r != "boom-linkname-export-cb" || innerDefers != 1 {
		panic(fmt.Sprintf("exportedCB mismatch: r=%v inner=%d", r, innerDefers))
	}
	innerDefers = 0
	if r := testNoExcept(); r != "boom-linkname-noexcept" || innerDefers != 1 {
		panic(fmt.Sprintf("noexcept mismatch: r=%v inner=%d", r, innerDefers))
	}
	innerDefers = 0
	if !testGoexit() || innerDefers != 1 {
		panic(fmt.Sprintf("goexit mismatch: inner=%d", innerDefers))
	}
	stk := testStackInside()
	for _, want := range []string{"main.goCmpStack", "main.testStackInside", "main.main"} {
		if !strings.Contains(stk, want) {
			panic(fmt.Sprintf("linkname stack missing %q:\n%s", want, stk))
		}
	}
	for _, bad := range []string{"$cfence", "$ccb", "__llgo2_c_fence_call"} {
		if strings.Contains(stk, bad) {
			panic(fmt.Sprintf("linkname stack leaked wrapper %q:\n%s", bad, stk))
		}
	}
	fmt.Println("M50_LINKNAME_FENCE_OK")
}
`
		if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
		extraLibs := []string{"-L" + tmp, "-Wl,-rpath," + tmp, "-lnofde_ln", "-lnoexcept_ln"}
		if runtime.GOOS == "darwin" {
			extraLibs = append(extraLibs, "-Wl,-export_dynamic")
		} else {
			extraLibs = append(extraLibs, "-Wl,--export-dynamic")
		}
		buildAndRun(t, modDir, extraLibs, func(t *testing.T, name, bin string) {
			out, err := exec.Command(bin).CombinedOutput()
			if err != nil || !strings.Contains(string(out), "M50_LINKNAME_FENCE_OK") {
				t.Fatalf("%s failed: err=%v\n%s", name, err, string(out))
			}
			if asmCode != "" {
				uout, uerr := exec.Command(bin, "uncaught_broken_fp").CombinedOutput()
				if uerr == nil {
					t.Fatalf("%s uncaught_broken_fp unexpectedly succeeded:\n%s", name, string(uout))
				}
				ustr := string(uout)
				for _, want := range []string{"panic: boom-linkname-broken-fp", "main.goBrokenFPPanic", "main.testBrokenFPUncaught", "main.main"} {
					if !strings.Contains(ustr, want) {
						t.Fatalf("%s uncaught_broken_fp missing %q:\n%s", name, want, ustr)
					}
				}
				for _, bad := range []string{"$cfence", "$ccb", "__llgo2_c_fence_call"} {
					if strings.Contains(ustr, bad) {
						t.Fatalf("%s uncaught_broken_fp leaked %q:\n%s", name, bad, ustr)
					}
				}
			}
		})
	})

	// Subtest 2: Normal C dylib WITH unwind tables -> auto-probe keeps __llgo2_c_fence_enabled == 0
	// (ZERO setjmp overhead!) while panic/recover still crosses C via zero-cost DWARF EH.
	t.Run("normal_eh_frame_zero_overhead", func(t *testing.T) {
		modDir := filepath.Join(tmp, "app_normal_eh")
		if err := os.MkdirAll(modDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module example.com/m50normaleh\n\ngo 1.25\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		src := `package main

import (
	"fmt"
	"unsafe"
)

//go:linkname cFenceEnabled C.__llgo2_c_fence_enabled
var cFenceEnabled int32

//go:linkname normalBsearch C.normal_bsearch
func normalBsearch(key, base unsafe.Pointer, nel, width uintptr, cmp func(a, b unsafe.Pointer) int32) unsafe.Pointer

func goCmpPanic(a, b unsafe.Pointer) int32 {
	panic("boom-normal-eh-zero-setjmp")
}

//go:noinline
func testNormalEH() (rec any) {
	defer func() { rec = recover() }()
	arr := [5]int32{10, 20, 30, 40, 50}
	k := int32(30)
	_ = normalBsearch(unsafe.Pointer(&k), unsafe.Pointer(&arr[0]), 5, 4, goCmpPanic)
	return nil
}

func main() {
	if cFenceEnabled != 0 {
		panic(fmt.Sprintf("expected __llgo2_c_fence_enabled == 0 for normal .eh_frame dylib, got %d", cFenceEnabled))
	}
	if r := testNormalEH(); r != "boom-normal-eh-zero-setjmp" {
		panic(fmt.Sprintf("normal EH panic mismatch: %v", r))
	}
	fmt.Println("M50_NORMAL_EH_ZERO_OVERHEAD_OK")
}
`
		if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
		extraLibs := []string{"-L" + tmp, "-Wl,-rpath," + tmp, "-lnormal_eh"}
		buildAndRun(t, modDir, extraLibs, func(t *testing.T, name, bin string) {
			out, err := exec.Command(bin).CombinedOutput()
			if err != nil || !strings.Contains(string(out), "M50_NORMAL_EH_ZERO_OVERHEAD_OK") {
				t.Fatalf("%s failed: err=%v\n%s", name, err, string(out))
			}
		})
	})

	// Subtest 3 (Darwin): Mixed dylib (normal .c + zero-.cfi .S) auto-arms fence via UNWIND_MODE_NONE check.
	if libMixed != "" {
		t.Run("mixed_no_cfi_asm_auto_detect", func(t *testing.T) {
			modDir := filepath.Join(tmp, "app_mixed_eh")
			if err := os.MkdirAll(modDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module example.com/m50mixed\n\ngo 1.25\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			src := `package main

import "fmt"

//go:linkname cFenceEnabled C.__llgo2_c_fence_enabled
var cFenceEnabled int32

//go:linkname callBrokenFP C.call_broken_fp
func callBrokenFP(cb func())

func goPanic() { panic("boom-mixed-no-cfi") }

//go:noinline
func testMixed() (rec any) {
	defer func() { rec = recover() }()
	callBrokenFP(goPanic)
	return nil
}

func main() {
	if cFenceEnabled == 0 {
		panic("expected __llgo2_c_fence_enabled == 1 for mixed no-.cfi asm dylib")
	}
	if r := testMixed(); r != "boom-mixed-no-cfi" {
		panic(fmt.Sprintf("mixed mismatch: %v", r))
	}
	fmt.Println("M50_MIXED_AUTO_DETECT_OK")
}
`
			if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(src), 0o644); err != nil {
				t.Fatal(err)
			}
			extraLibs := []string{"-L" + tmp, "-Wl,-rpath," + tmp, "-lmixed_eh"}
			buildAndRun(t, modDir, extraLibs, func(t *testing.T, name, bin string) {
				out, err := exec.Command(bin).CombinedOutput()
				if err != nil || !strings.Contains(string(out), "M50_MIXED_AUTO_DETECT_OK") {
					t.Fatalf("%s failed: err=%v\n%s", name, err, string(out))
				}
			})
		})
	}
}

// TestM50MultiSoAndMultiArchiveIsolation verifies that a SINGLE binary linking
// multiple mixed shared libraries (.so/.dylib) AND multiple static archives (.a)
// simultaneously — both WITH and WITHOUT unwind tables, plus transitive
// (.so -> .so, .a -> .a, .a -> .so) dependencies and runtime dlopen() —
// isolates each call site independently:
//   - Call sites targeting unwind-safe .so/.dylib or unwind-safe .a pay ZERO
//     setjmp overhead (probe == 0) even while unsafe .so/.a/dlopen libs coexist
//     in the same process.
//   - Call sites targeting no-.eh_frame .so/.a, transitive unsafe chains, or
//     dlopen'd no-.eh_frame libs are automatically fenced (probe == 1) and
//     cleanly propagate Go panic/recover across C on both LLVM -O2 and Kova -O2.
//   - Unreferenced static archive members are never pulled into the binary.
func TestM50MultiSoAndMultiArchiveIsolation(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("multi-.so/multi-.a isolation test targets darwin/linux")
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

	buildShared := func(name, cSrc string, extra ...string) string {
		t.Helper()
		srcPath := filepath.Join(tmp, name+".c")
		if err := os.WriteFile(srcPath, []byte(cSrc), 0o644); err != nil {
			t.Fatal(err)
		}
		libPath := filepath.Join(tmp, "lib"+name+libExt)
		args := []string{"-shared", "-O2", "-fPIC"}
		if runtime.GOOS == "darwin" {
			args = append(args, "-install_name", "@rpath/lib"+name+".dylib")
		}
		args = append(args, extra...)
		args = append(args, "-o", libPath, srcPath)
		if out, err := exec.Command("clang", args...).CombinedOutput(); err != nil {
			t.Fatalf("clang build %s failed: %v\n%s", libPath, err, string(out))
		}
		return libPath
	}

	compileObj := func(name, cSrc string, extra ...string) string {
		t.Helper()
		srcPath := filepath.Join(tmp, name+".c")
		objPath := filepath.Join(tmp, name+".o")
		if err := os.WriteFile(srcPath, []byte(cSrc), 0o644); err != nil {
			t.Fatal(err)
		}
		args := append([]string{"-c", "-O2"}, extra...)
		args = append(args, srcPath, "-o", objPath)
		if out, err := exec.Command("clang", args...).CombinedOutput(); err != nil {
			t.Fatalf("clang obj %s failed: %v\n%s", name, err, string(out))
		}
		return objPath
	}

	buildArchive := func(name string, objs ...string) string {
		t.Helper()
		aPath := filepath.Join(tmp, "lib"+name+".a")
		args := append([]string{"rcs", aPath}, objs...)
		if out, err := exec.Command("ar", args...).CombinedOutput(); err != nil {
			t.Fatalf("ar %s failed: %v\n%s", aPath, err, string(out))
		}
		return aPath
	}

	const bsearchBody = `
#include <stddef.h>
void *%s(const void *key, const void *base, size_t nel, size_t width,
         int (*cmp)(const void *, const void *)) {
    void *try_;
    int sign;
    while (nel > 0) {
        try_ = (char *)base + width * (nel / 2);
        sign = cmp(key, try_);
        if (sign < 0) nel /= 2;
        else if (sign > 0) { base = (char *)try_ + width; nel -= nel / 2 + 1; }
        else return try_;
    }
    return NULL;
}
`
	noUnwindFlags := []string{"-fno-unwind-tables", "-fno-asynchronous-unwind-tables", "-fno-exceptions", "-fomit-frame-pointer"}

	// (1) Safe shared library WITH unwind tables.
	buildShared("normal_iso",
		strings.ReplaceAll(bsearchBody, "%s", "normal_so_bsearch")+"\nint normal_so_leaf(int a, int b) { return a + b; }\n")

	// (2) Unsafe shared library WITHOUT unwind tables.
	buildShared("nofde_iso",
		strings.ReplaceAll(bsearchBody, "%s", "nofde_so_bsearch"),
		noUnwindFlags...)

	// (3) Shared library WITH unwind tables that transitively calls libnofde_iso (.so -> .so).
	wrapArgs := []string{"-L" + tmp, "-Wl,-rpath," + tmp, "-lnofde_iso"}
	buildShared("wrap_nofde_iso", `
#include <stddef.h>
extern void *nofde_so_bsearch(const void*, const void*, size_t, size_t, int (*)(const void*, const void*));
void *wrap_nofde_so_bsearch(const void *key, const void *base, size_t nel, size_t width,
                            int (*cmp)(const void *, const void *)) {
    return nofde_so_bsearch(key, base, nel, width, cmp);
}
`, wrapArgs...)

	// (4) Safe static archive WITH unwind tables (+ an unreferenced dead no-unwind member).
	withEHObj := compileObj("with_eh_a",
		strings.ReplaceAll(bsearchBody, "%s", "with_eh_a_bsearch")+"\nint with_eh_a_leaf(int a, int b) { return a * 3 + b; }\n")
	deadNoEHObj := compileObj("dead_unused_a",
		"int dead_unused_archive_sentinel(void) { return 999; }\n",
		noUnwindFlags...)
	buildArchive("with_eh_iso", withEHObj, deadNoEHObj)

	// (5) Unsafe static archive WITHOUT unwind tables.
	withoutEHObj := compileObj("without_eh_a",
		strings.ReplaceAll(bsearchBody, "%s", "without_eh_a_bsearch"),
		noUnwindFlags...)
	buildArchive("without_eh_iso", withoutEHObj)

	// (6) Static archive WITH unwind tables calling (a) libwithout_eh_iso.a and (b) libnofde_iso.dylib/.so.
	transAObj := compileObj("trans_a_calls_a", `
#include <stddef.h>
extern void *without_eh_a_bsearch(const void*, const void*, size_t, size_t, int (*)(const void*, const void*));
void *trans_a_calls_a(const void *key, const void *base, size_t nel, size_t width,
                      int (*cmp)(const void *, const void *)) {
    return without_eh_a_bsearch(key, base, nel, width, cmp);
}
`)
	transSOObj := compileObj("trans_a_calls_so", `
#include <stddef.h>
extern void *nofde_so_bsearch(const void*, const void*, size_t, size_t, int (*)(const void*, const void*));
void *trans_a_calls_so(const void *key, const void *base, size_t nel, size_t width,
                       int (*cmp)(const void *, const void *)) {
    return nofde_so_bsearch(key, base, nel, width, cmp);
}
`)
	buildArchive("trans_eh_iso", transAObj, transSOObj)

	// (7) Runtime-dlopen'd unsafe shared library (NOT linked at build time!).
	libDlopen := buildShared("dlopen_nofde_iso", `
void dlopen_nofde_call(void (*cb)(void)) {
    cb();
}
`, noUnwindFlags...)

	modDir := filepath.Join(tmp, "app_multi_iso")
	if err := os.MkdirAll(modDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module example.com/m50multiiso\n\ngo 1.25\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	mainSrc := strings.ReplaceAll(strings.ReplaceAll(`package main

/*
#cgo LDFLAGS: -L__LIBDIR__ -Wl,-rpath,__LIBDIR__ -lnormal_iso -lnofde_iso -lwrap_nofde_iso -lwith_eh_iso -lwithout_eh_iso -ltrans_eh_iso
#include <stddef.h>
#include <stdint.h>
#include <dlfcn.h>

extern void *normal_so_bsearch(const void*, const void*, size_t, size_t, int (*)(const void*, const void*));
extern void *nofde_so_bsearch(const void*, const void*, size_t, size_t, int (*)(const void*, const void*));
extern void *wrap_nofde_so_bsearch(const void*, const void*, size_t, size_t, int (*)(const void*, const void*));
extern void *with_eh_a_bsearch(const void*, const void*, size_t, size_t, int (*)(const void*, const void*));
extern void *without_eh_a_bsearch(const void*, const void*, size_t, size_t, int (*)(const void*, const void*));
extern void *trans_a_calls_a(const void*, const void*, size_t, size_t, int (*)(const void*, const void*));
extern void *trans_a_calls_so(const void*, const void*, size_t, size_t, int (*)(const void*, const void*));
extern int __llgo2_c_fence_probe_addr(void*);

extern int goCgoCmpPanic(void *a, void *b);
extern void goDlopenPanic(void);

static int probe_normal_so(void)    { return __llgo2_c_fence_probe_addr((void*)normal_so_bsearch); }
static int probe_nofde_so(void)     { return __llgo2_c_fence_probe_addr((void*)nofde_so_bsearch); }
static int probe_wrap_nofde_so(void){ return __llgo2_c_fence_probe_addr((void*)wrap_nofde_so_bsearch); }
static int probe_with_eh_a(void)    { return __llgo2_c_fence_probe_addr((void*)with_eh_a_bsearch); }
static int probe_without_eh_a(void) { return __llgo2_c_fence_probe_addr((void*)without_eh_a_bsearch); }
static int probe_trans_a_a(void)    { return __llgo2_c_fence_probe_addr((void*)trans_a_calls_a); }
static int probe_trans_a_so(void)   { return __llgo2_c_fence_probe_addr((void*)trans_a_calls_so); }

static void* get_cgo_cmp_cb(void) { return (void*)goCgoCmpPanic; }

static void (*g_dlopen_fn)(void (*)(void)) = NULL;
static int load_dlopen_lib(const char *path) {
    void *h = dlopen(path, RTLD_NOW);
    if (!h) return -1;
    g_dlopen_fn = (void (*)(void (*)(void)))dlsym(h, "dlopen_nofde_call");
    if (!g_dlopen_fn) return -2;
    return __llgo2_c_fence_probe_addr((void*)g_dlopen_fn);
}
static void invoke_dlopen_fn(void) {
    if (g_dlopen_fn) g_dlopen_fn(goDlopenPanic);
}
*/
import "C"

import (
	"fmt"
	"unsafe"
)

// Pure //go:linkname bindings for all 6 libraries in the same binary!
//go:linkname lnNormalSOBsearch C.normal_so_bsearch
func lnNormalSOBsearch(key, base unsafe.Pointer, nel, width uintptr, cmp func(a, b unsafe.Pointer) int32) unsafe.Pointer

//go:linkname lnNoFDESOBsearch C.nofde_so_bsearch
func lnNoFDESOBsearch(key, base unsafe.Pointer, nel, width uintptr, cmp func(a, b unsafe.Pointer) int32) unsafe.Pointer

//go:linkname lnWrapNoFDESOBsearch C.wrap_nofde_so_bsearch
func lnWrapNoFDESOBsearch(key, base unsafe.Pointer, nel, width uintptr, cmp func(a, b unsafe.Pointer) int32) unsafe.Pointer

//go:linkname lnWithEHABsearch C.with_eh_a_bsearch
func lnWithEHABsearch(key, base unsafe.Pointer, nel, width uintptr, cmp func(a, b unsafe.Pointer) int32) unsafe.Pointer

//go:linkname lnWithoutEHABsearch C.without_eh_a_bsearch
func lnWithoutEHABsearch(key, base unsafe.Pointer, nel, width uintptr, cmp func(a, b unsafe.Pointer) int32) unsafe.Pointer

//go:linkname lnTransACallsA C.trans_a_calls_a
func lnTransACallsA(key, base unsafe.Pointer, nel, width uintptr, cmp func(a, b unsafe.Pointer) int32) unsafe.Pointer

//go:linkname lnTransACallsSO C.trans_a_calls_so
func lnTransACallsSO(key, base unsafe.Pointer, nel, width uintptr, cmp func(a, b unsafe.Pointer) int32) unsafe.Pointer

var curTag string
var deferHits int

//export goCgoCmpPanic
func goCgoCmpPanic(a, b unsafe.Pointer) C.int {
	defer func() { deferHits++ }()
	panic(curTag)
}

//export goDlopenPanic
func goDlopenPanic() {
	defer func() { deferHits++ }()
	panic("cgo:dlopen_nofde")
}

func goLnCmpPanic(a, b unsafe.Pointer) int32 {
	defer func() { deferHits++ }()
	panic(curTag)
}

//go:noinline
func runExpectPanic(tag string, fn func()) {
	curTag = tag
	deferHits = 0
	var got any
	func() {
		defer func() { got = recover() }()
		fn()
	}()
	if got != tag || deferHits != 1 {
		panic(fmt.Sprintf("mismatch for %s: got=%v deferHits=%d", tag, got, deferHits))
	}
}

func assertProbe(name string, got, want C.int) {
	if got != want {
		panic(fmt.Sprintf("probe(%s) = %d, want %d", name, got, want))
	}
}

func main() {
	// 1. Verify exact per-target isolation BEFORE dlopen:
	//    Safe .so and safe .a MUST stay 0 (ZERO setjmp!) even with unsafe .so/.a coexisting!
	assertProbe("normal_so", C.probe_normal_so(), 0)
	assertProbe("with_eh_a", C.probe_with_eh_a(), 0)
	assertProbe("nofde_so", C.probe_nofde_so(), 1)
	assertProbe("wrap_nofde_so", C.probe_wrap_nofde_so(), 1)
	assertProbe("without_eh_a", C.probe_without_eh_a(), 1)
	assertProbe("trans_a_a", C.probe_trans_a_a(), 1)
	assertProbe("trans_a_so", C.probe_trans_a_so(), 1)

	arr := [5]C.int{10, 20, 30, 40, 50}
	key := C.int(30)
	cb := (*[0]byte)(C.get_cgo_cmp_cb())

	// 2. Verify panic/recover via direct CGo calls across all 7 targets:
	runExpectPanic("cgo:normal_so", func() {
		C.normal_so_bsearch(unsafe.Pointer(&key), unsafe.Pointer(&arr[0]), 5, 4, cb)
	})
	runExpectPanic("cgo:nofde_so", func() {
		C.nofde_so_bsearch(unsafe.Pointer(&key), unsafe.Pointer(&arr[0]), 5, 4, cb)
	})
	runExpectPanic("cgo:wrap_nofde_so", func() {
		C.wrap_nofde_so_bsearch(unsafe.Pointer(&key), unsafe.Pointer(&arr[0]), 5, 4, cb)
	})
	runExpectPanic("cgo:with_eh_a", func() {
		C.with_eh_a_bsearch(unsafe.Pointer(&key), unsafe.Pointer(&arr[0]), 5, 4, cb)
	})
	runExpectPanic("cgo:without_eh_a", func() {
		C.without_eh_a_bsearch(unsafe.Pointer(&key), unsafe.Pointer(&arr[0]), 5, 4, cb)
	})
	runExpectPanic("cgo:trans_a_a", func() {
		C.trans_a_calls_a(unsafe.Pointer(&key), unsafe.Pointer(&arr[0]), 5, 4, cb)
	})
	runExpectPanic("cgo:trans_a_so", func() {
		C.trans_a_calls_so(unsafe.Pointer(&key), unsafe.Pointer(&arr[0]), 5, 4, cb)
	})

	// 3. Verify panic/recover via pure //go:linkname across all 7 targets:
	runExpectPanic("ln:normal_so", func() {
		lnNormalSOBsearch(unsafe.Pointer(&key), unsafe.Pointer(&arr[0]), 5, 4, goLnCmpPanic)
	})
	runExpectPanic("ln:nofde_so", func() {
		lnNoFDESOBsearch(unsafe.Pointer(&key), unsafe.Pointer(&arr[0]), 5, 4, goLnCmpPanic)
	})
	runExpectPanic("ln:wrap_nofde_so", func() {
		lnWrapNoFDESOBsearch(unsafe.Pointer(&key), unsafe.Pointer(&arr[0]), 5, 4, goLnCmpPanic)
	})
	runExpectPanic("ln:with_eh_a", func() {
		lnWithEHABsearch(unsafe.Pointer(&key), unsafe.Pointer(&arr[0]), 5, 4, goLnCmpPanic)
	})
	runExpectPanic("ln:without_eh_a", func() {
		lnWithoutEHABsearch(unsafe.Pointer(&key), unsafe.Pointer(&arr[0]), 5, 4, goLnCmpPanic)
	})
	runExpectPanic("ln:trans_a_a", func() {
		lnTransACallsA(unsafe.Pointer(&key), unsafe.Pointer(&arr[0]), 5, 4, goLnCmpPanic)
	})
	runExpectPanic("ln:trans_a_so", func() {
		lnTransACallsSO(unsafe.Pointer(&key), unsafe.Pointer(&arr[0]), 5, 4, goLnCmpPanic)
	})

	// 4. Warm invoke_dlopen_fn() BEFORE dlopen (caches site token), then runtime dlopen()
	//    of an unsafe no-.eh_frame shared library (invalidates epoch & arms fence):
	C.invoke_dlopen_fn()
	cPath := C.CString("__DLOPEN_LIB__")
	assertProbe("dlopen_nofde", C.load_dlopen_lib(cPath), 1)
	runExpectPanic("cgo:dlopen_nofde", func() {
		C.invoke_dlopen_fn()
	})

	// 5. After dlopen, safe .so and safe .a MUST STILL probe == 0 (0 setjmp)!
	assertProbe("normal_so_post_dlopen", C.probe_normal_so(), 0)
	assertProbe("with_eh_a_post_dlopen", C.probe_with_eh_a(), 0)

	fmt.Println("M50_MULTI_ISO_OK")
}
`, "__LIBDIR__", tmp), "__DLOPEN_LIB__", libDlopen)
	if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(mainSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	hasKova := func() bool {
		if _, err := exec.LookPath("kova"); err == nil {
			return true
		}
		home, _ := os.UserHomeDir()
		if _, e1 := os.Stat(filepath.Join(home, ".local", "lib", "libkova.dylib")); e1 == nil {
			return true
		}
		if _, e2 := os.Stat(filepath.Join(home, ".local", "lib", "libkova.so")); e2 == nil {
			return true
		}
		return false
	}

	backends := []struct {
		name string
		make func() (backend.Backend, error)
	}{
		{"llvm_O2", func() (backend.Backend, error) { return llvm.New(spec, backend.OptO2, false) }},
	}
	if hasKova() {
		backends = append(backends, struct {
			name string
			make func() (backend.Backend, error)
		}{"kova_O2", func() (backend.Backend, error) { return kova.New(spec), nil }})
	}

	for _, bc := range backends {
		t.Run(bc.name, func(t *testing.T) {
			be, err := bc.make()
			if err != nil {
				t.Fatal(err)
			}
			defer be.Close()
			bin := filepath.Join(t.TempDir(), "multi_iso_"+bc.name)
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
				t.Fatalf("BuildModule(%s): %v", bc.name, err)
			}
			out, err := exec.Command(bin).CombinedOutput()
			if err != nil || !strings.Contains(string(out), "M50_MULTI_ISO_OK") {
				t.Fatalf("multi_iso_%s failed: err=%v\n%s", bc.name, err, string(out))
			}
			// Verify unreferenced dead archive member was NOT pulled into the final binary.
			if nmOut, err := exec.Command("nm", bin).CombinedOutput(); err == nil {
				if strings.Contains(string(nmOut), "dead_unused_archive_sentinel") {
					t.Fatalf("multi_iso_%s unexpectedly pulled dead archive member dead_unused_archive_sentinel", bc.name)
				}
			}
		})
	}
}

// TestM50SharedCacheAndCrossPkgCallbackGating verifies:
//  1. A callback-free program sharing a build cache emits LITERAL ZERO fence
//     symbols ($cfence, _llgo2_fence_, __llgo2_c_fence_check_site) in the binary.
//  2. Rebuilding with the SAME shared cache and the SAME callback-free helper
//     package imported by a main package that declares //export propagates
//     whole-program HasCCallback into the helper package (zero stale cache hits)
//     and cleanly recovers a panic across a -fno-unwind-tables dylib.
func TestM50SharedCacheAndCrossPkgCallbackGating(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("cross-pkg cfence cache gating test targets darwin/linux")
	}
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	sharedCache := filepath.Join(tmp, "cache")
	libExt := ".so"
	if runtime.GOOS == "darwin" {
		libExt = ".dylib"
	}

	cSrc := filepath.Join(tmp, "xpkg_nofde.c")
	if err := os.WriteFile(cSrc, []byte(`
int xpkg_add(int a, int b) { return a + b; }
void xpkg_invoke(void (*cb)(void)) { cb(); }
`), 0o644); err != nil {
		t.Fatal(err)
	}
	libPath := filepath.Join(tmp, "libxpkg_nofde"+libExt)
	ccArgs := []string{
		"-shared", "-O2", "-fPIC",
		"-fno-unwind-tables", "-fno-asynchronous-unwind-tables", "-fno-exceptions", "-fomit-frame-pointer",
		"-o", libPath, cSrc,
	}
	if runtime.GOOS == "darwin" {
		ccArgs = append([]string{"-install_name", "@rpath/libxpkg_nofde.dylib"}, ccArgs...)
	}
	if out, err := exec.Command("clang", ccArgs...).CombinedOutput(); err != nil {
		t.Fatalf("clang build libxpkg_nofde failed: %v\n%s", err, string(out))
	}

	modDir := filepath.Join(tmp, "mod")
	if err := os.MkdirAll(filepath.Join(modDir, "cwrap"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(modDir, "cmd", "nocb"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(modDir, "cmd", "withcb"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module example.com/m50xpkg\n\ngo 1.25\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Helper package has ZERO callbacks of its own, only CGo + //go:linkname C calls.
	cwrapSrc := strings.ReplaceAll(`package cwrap

/*
#cgo LDFLAGS: -L__LIBDIR__ -Wl,-rpath,__LIBDIR__ -lxpkg_nofde
extern int xpkg_add(int a, int b);
extern void xpkg_invoke(void (*cb)(void));
static void call_ptr(void *fn) { xpkg_invoke((void (*)(void))fn); }
*/
import "C"
import "unsafe"

//go:linkname lnAdd C.xpkg_add
func lnAdd(a, b int32) int32

//go:linkname lnInvokeRaw C.xpkg_invoke
func lnInvokeRaw(cb unsafe.Pointer)

func AddCgo(a, b int) int { return int(C.xpkg_add(C.int(a), C.int(b))) }
func AddLN(a, b int) int  { return int(lnAdd(int32(a), int32(b))) }
func InvokeCgo(cb unsafe.Pointer) { C.call_ptr(cb) }
func InvokeLN(cb unsafe.Pointer)  { lnInvokeRaw(cb) }
`, "__LIBDIR__", tmp)
	if err := os.WriteFile(filepath.Join(modDir, "cwrap", "cwrap.go"), []byte(cwrapSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	// App 1: ZERO callbacks anywhere in the build graph.
	nocbSrc := `package main
import (
	"fmt"
	"example.com/m50xpkg/cwrap"
)
func main() {
	fmt.Println("NOCB", cwrap.AddCgo(19, 23), cwrap.AddLN(20, 22))
}
`
	if err := os.WriteFile(filepath.Join(modDir, "cmd", "nocb", "main.go"), []byte(nocbSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	// App 2: Imports the SAME cwrap package and registers a //export callback in main.
	withcbSrc := `package main

/*
extern void xpkgGoPanic(void);
static void* get_cb(void) { return (void*)xpkgGoPanic; }
*/
import "C"
import (
	"fmt"
	"unsafe"
	"example.com/m50xpkg/cwrap"
)

//export xpkgGoPanic
func xpkgGoPanic() {
	panic("xpkg-boom")
}

//go:noinline
func callAndRecover(fn func()) (rec any) {
	defer func() { rec = recover() }()
	fn()
	return nil
}

func main() {
	cb := unsafe.Pointer(C.get_cb())
	r1 := callAndRecover(func() { cwrap.InvokeCgo(cb) })
	r2 := callAndRecover(func() { cwrap.InvokeLN(cb) })
	if r1 != "xpkg-boom" || r2 != "xpkg-boom" {
		panic(fmt.Sprintf("unexpected recover: r1=%v r2=%v", r1, r2))
	}
	fmt.Println("WITHCB_OK", cwrap.AddCgo(10, 32), cwrap.AddLN(21, 21))
}
`
	if err := os.WriteFile(filepath.Join(modDir, "cmd", "withcb", "main.go"), []byte(withcbSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	be, err := llvm.New(spec, backend.OptO2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()

	// 1. Build & run callback-free app first (populates sharedCache with unfenced cwrap).
	binNoCB := filepath.Join(tmp, "app_nocb")
	if _, err := driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  modDir,
		EntryPkg:   "./cmd/nocb",
		GOROOT:     runtime.GOROOT(),
		Target:     spec,
		Backend:    be,
		Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true},
		CacheDir:   sharedCache,
		RuntimeC:   filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c"),
		OutputPath: binNoCB,
	}); err != nil {
		t.Fatalf("BuildModule(nocb): %v", err)
	}
	if out, err := exec.Command(binNoCB).CombinedOutput(); err != nil || !strings.Contains(string(out), "NOCB 42 42") {
		t.Fatalf("run app_nocb failed: err=%v\n%s", err, string(out))
	}
	if nmOut, err := exec.Command("nm", binNoCB).CombinedOutput(); err == nil {
		nms := string(nmOut)
		for _, forbidden := range []string{"$cfence", "_llgo2_fence_", "__llgo2_c_fence_check_site", "__llgo2_c_fence_push"} {
			if strings.Contains(nms, forbidden) {
				t.Fatalf("callback-free binary unexpectedly contains fence symbol %q", forbidden)
			}
		}
	}

	// 2. Build & run callback-enabled app sharing the EXACT same cache!
	binWithCB := filepath.Join(tmp, "app_withcb")
	if _, err := driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  modDir,
		EntryPkg:   "./cmd/withcb",
		GOROOT:     runtime.GOROOT(),
		Target:     spec,
		Backend:    be,
		Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true},
		CacheDir:   sharedCache,
		RuntimeC:   filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c"),
		OutputPath: binWithCB,
	}); err != nil {
		t.Fatalf("BuildModule(withcb): %v", err)
	}
	if out, err := exec.Command(binWithCB).CombinedOutput(); err != nil || !strings.Contains(string(out), "WITHCB_OK 42 42") {
		t.Fatalf("run app_withcb failed: err=%v\n%s", err, string(out))
	}

	// 3. Rebuild callback-free app AGAIN with the populated cache -> must STILL have 0 fence symbols!
	binNoCB2 := filepath.Join(tmp, "app_nocb2")
	if _, err := driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  modDir,
		EntryPkg:   "./cmd/nocb",
		GOROOT:     runtime.GOROOT(),
		Target:     spec,
		Backend:    be,
		Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true},
		CacheDir:   sharedCache,
		RuntimeC:   filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c"),
		OutputPath: binNoCB2,
	}); err != nil {
		t.Fatalf("BuildModule(nocb2): %v", err)
	}
	if nmOut, err := exec.Command("nm", binNoCB2).CombinedOutput(); err == nil {
		nms := string(nmOut)
		for _, forbidden := range []string{"$cfence", "_llgo2_fence_", "__llgo2_c_fence_check_site", "__llgo2_c_fence_push"} {
			if strings.Contains(nms, forbidden) {
				t.Fatalf("warm callback-free binary unexpectedly pulled fenced symbol %q from shared cache", forbidden)
			}
		}
	}
}

// TestM50ReturnsTwiceSetjmpNeverFenced verifies that returns_twice / non-local-jump
// C primitives (sigsetjmp/__sigsetjmp/setjmp/siglongjmp/longjmp) are NEVER wrapped
// in a cold $cfence trampoline even when HasCCallback == true in the same binary
// (regression for _demo/c/setjmp on ARM64).
func TestM50ReturnsTwiceSetjmpNeverFenced(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("sigsetjmp regression test targets darwin/linux")
	}
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	modDir := filepath.Join(tmp, "app")
	if err := os.MkdirAll(modDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module example.com/m50setjmp\n\ngo 1.25\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sigsetjmpSym := "C.sigsetjmp"
	if runtime.GOOS == "linux" {
		sigsetjmpSym = "C.__sigsetjmp"
	}
	src := `package main

import (
	"fmt"
	"unsafe"
)

// Register a C->Go callback in the same package so HasCCallback == true!
//go:linkname exportedCb C.m50_setjmp_dummy_cb
func exportedCb() {}

//go:linkname sigsetjmp ` + sigsetjmpSym + `
func sigsetjmp(env unsafe.Pointer, savemask int32) int32

//go:linkname siglongjmp C.siglongjmp
func siglongjmp(env unsafe.Pointer, val int32)

func main() {
	var jb [64]uintptr
	switch ret := sigsetjmp(unsafe.Pointer(&jb[0]), 0); ret {
	case 0:
		fmt.Println("SETJMP_ENTER")
		siglongjmp(unsafe.Pointer(&jb[0]), 42)
	default:
		fmt.Printf("SETJMP_OK=%d\n", ret)
	}
}
`
	if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	backends := []struct {
		name string
		make func() (backend.Backend, error)
	}{
		{"llvm_O2", func() (backend.Backend, error) { return llvm.New(spec, backend.OptO2, false) }},
	}
	if _, err := exec.LookPath("kova"); err == nil {
		backends = append(backends, struct {
			name string
			make func() (backend.Backend, error)
		}{"kova_O2", func() (backend.Backend, error) { return kova.New(spec), nil }})
	} else if home, herr := os.UserHomeDir(); herr == nil {
		if _, e1 := os.Stat(filepath.Join(home, ".local", "lib", "libkova.dylib")); e1 == nil {
			backends = append(backends, struct {
				name string
				make func() (backend.Backend, error)
			}{"kova_O2", func() (backend.Backend, error) { return kova.New(spec), nil }})
		} else if _, e2 := os.Stat(filepath.Join(home, ".local", "lib", "libkova.so")); e2 == nil {
			backends = append(backends, struct {
				name string
				make func() (backend.Backend, error)
			}{"kova_O2", func() (backend.Backend, error) { return kova.New(spec), nil }})
		}
	}

	for _, bc := range backends {
		t.Run(bc.name, func(t *testing.T) {
			be, err := bc.make()
			if err != nil {
				t.Fatal(err)
			}
			defer be.Close()
			bin := filepath.Join(t.TempDir(), "m50_setjmp_"+bc.name)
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
				t.Fatalf("BuildModule(%s): %v", bc.name, err)
			}
			out, err := exec.Command(bin).CombinedOutput()
			if err != nil || !strings.Contains(string(out), "SETJMP_ENTER") || !strings.Contains(string(out), "SETJMP_OK=42") {
				t.Fatalf("m50_setjmp_%s failed: err=%v\n%s", bc.name, err, string(out))
			}
			if nmOut, err := exec.Command("nm", bin).CombinedOutput(); err == nil {
				for _, bad := range []string{"sigsetjmp.1$cfence", "__sigsetjmp.1$cfence", "siglongjmp.1$cfence", "siglongjmp.2$cfence"} {
					if strings.Contains(string(nmOut), bad) {
						t.Fatalf("m50_setjmp_%s unexpectedly wrapped setjmp/longjmp in %q", bc.name, bad)
					}
				}
			}
		})
	}
}

