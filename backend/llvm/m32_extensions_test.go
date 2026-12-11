package llvm_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/backend/llvm"
	"github.com/xgo-dev/llgo2/backend/router"
	"github.com/xgo-dev/llgo2/driver"
	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/target"
)

func TestM32StdcallWindows386IR(t *testing.T) {
	t.Setenv("LLGO2_VERIFY_IR", "1")
	const src = `package win32test

import "unsafe"

//llgo:link WndProc stdcall.WndProc
func WndProc(hwnd uintptr, msg uint32, wparam, lparam uintptr) uintptr { return 0 }

//go:linkname DefWndProc stdcall.DefWndProc
func DefWndProc(hwnd uintptr, msg uint32) uintptr

//llgo:stdcall
type Callback func(hwnd uintptr, msg uint32) uintptr

//go:noinline
func CallDirect(h uintptr, m uint32) uintptr {
	return WndProc(h, m, 1, 2) + DefWndProc(h, m)
}

//go:noinline
func CallIndirect(cb Callback, h uintptr, m uint32) uintptr {
	if cb == nil {
		return 0
	}
	return cb(h, m)
}

var _ = unsafe.Pointer(nil)
`
	spec386, err := target.Resolve("windows", "386", "")
	if err != nil {
		t.Fatalf("Resolve windows/386: %v", err)
	}
	be386, err := llvm.New(spec386, backend.OptO0, true)
	if err != nil {
		t.Fatalf("llvm.New windows/386: %v", err)
	}
	defer be386.Close()

	res386, err := driver.CompilePackage(driver.CompileRequest{
		PkgPath:   "example.com/win32test",
		GoVersion: "go1.26",
		Target:    spec386,
		Sources:   []frontend.SourceFile{{Name: "win32.go", Src: src}},
		Backend:   be386,
		Opts: backend.Options{
			OptLevel: backend.OptO0,
			EmitIR:   true,
		},
	})
	if err != nil {
		t.Fatalf("CompilePackage windows/386: %v", err)
	}
	if !strings.Contains(res386.IR, "declare x86_stdcallcc i32 @WndProc(") {
		t.Fatalf("expected declare x86_stdcallcc @WndProc in windows/386 IR, got:\n%s", res386.IR)
	}
	if !strings.Contains(res386.IR, "declare x86_stdcallcc i32 @DefWndProc(") {
		t.Fatalf("expected declare x86_stdcallcc @DefWndProc in windows/386 IR, got:\n%s", res386.IR)
	}
	if !strings.Contains(res386.IR, "call x86_stdcallcc i32 @WndProc(") || !strings.Contains(res386.IR, "call x86_stdcallcc i32 @DefWndProc(") {
		t.Fatalf("expected call x86_stdcallcc @WndProc/@DefWndProc in windows/386 IR, got:\n%s", res386.IR)
	}
	if !strings.Contains(res386.IR, "call x86_stdcallcc i32 %") {
		t.Fatalf("expected indirect call x86_stdcallcc in windows/386 IR, got:\n%s", res386.IR)
	}

	// On Win64 (windows/amd64), stdcall must lower via standard Win64 CC (no x86_stdcallcc).
	spec64, err := target.Resolve("windows", "amd64", "")
	if err != nil {
		t.Fatalf("Resolve windows/amd64: %v", err)
	}
	be64, err := llvm.New(spec64, backend.OptO0, true)
	if err != nil {
		t.Fatalf("llvm.New windows/amd64: %v", err)
	}
	defer be64.Close()

	res64, err := driver.CompilePackage(driver.CompileRequest{
		PkgPath:   "example.com/win32test",
		GoVersion: "go1.26",
		Target:    spec64,
		Sources:   []frontend.SourceFile{{Name: "win32.go", Src: src}},
		Backend:   be64,
		Opts: backend.Options{
			OptLevel: backend.OptO0,
			EmitIR:   true,
		},
	})
	if err != nil {
		t.Fatalf("CompilePackage windows/amd64: %v", err)
	}
	if strings.Contains(res64.IR, "x86_stdcallcc") {
		t.Fatalf("windows/amd64 must not emit x86_stdcallcc, got:\n%s", res64.IR)
	}
}

func TestM32PyBindingsAndLLGoIntrinsics(t *testing.T) {
	files := map[string]string{
		"go.mod": "module example.com/pyintr\n\ngo 1.26\n",
		"pymath/mockpy.c": `
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>

typedef struct {
    int kind; // 1=mod, 2=fn, 3=str, 4=list, 5=tuple
    char name[64];
    intptr_t count;
    void* items[8];
} MockPyObj;

static MockPyObj* make_obj(int kind, const char* name) {
    MockPyObj* o = (MockPyObj*)calloc(1, sizeof(MockPyObj));
    o->kind = kind;
    if (name) strncpy(o->name, name, sizeof(o->name) - 1);
    return o;
}

void* PyImport_ImportModule(const char* name) {
    return make_obj(1, name);
}

int Py_IsInitialized(void) {
    return 1;
}

void Py_InitializeEx(int initsigs) {
    (void)initsigs;
}

void* PyObject_GetAttrString(void* mod, const char* attr) {
    MockPyObj* m = (MockPyObj*)mod;
    char buf[64];
    snprintf(buf, sizeof(buf), "%s.%s", m ? m->name : "?", attr);
    return make_obj(2, buf);
}

void* PyUnicode_FromStringAndSize(const char* s, intptr_t len) {
    MockPyObj* o = make_obj(3, "");
    if (s && len > 0) {
        intptr_t n = len < 63 ? len : 63;
        memcpy(o->name, s, (size_t)n);
        o->name[n] = '\0';
    }
    return o;
}

void* PyList_New(intptr_t len) {
    MockPyObj* o = make_obj(4, "list");
    o->count = len;
    return o;
}

int PyList_SetItem(void* list, intptr_t idx, void* item) {
    MockPyObj* o = (MockPyObj*)list;
    if (o && idx >= 0 && idx < 8) o->items[idx] = item;
    return 0;
}

void* PyTuple_New(intptr_t len) {
    MockPyObj* o = make_obj(5, "tuple");
    o->count = len;
    return o;
}

int PyTuple_SetItem(void* tup, intptr_t idx, void* item) {
    MockPyObj* o = (MockPyObj*)tup;
    if (o && idx >= 0 && idx < 8) o->items[idx] = item;
    return 0;
}

void* PyObject_CallNoArgs(void* fn) {
    MockPyObj* f = (MockPyObj*)fn;
    char buf[64];
    snprintf(buf, sizeof(buf), "noarg:%s", f ? f->name : "?");
    return make_obj(3, buf);
}

void* PyObject_CallOneArg(void* fn, void* a0) {
    MockPyObj* f = (MockPyObj*)fn;
    MockPyObj* x0 = (MockPyObj*)a0;
    char buf[64];
    snprintf(buf, sizeof(buf), "onearg:%s(%s)", f ? f->name : "?", x0 ? x0->name : "nil");
    return make_obj(3, buf);
}

void* PyObject_CallFunctionObjArgs(void* fn, ...) {
    MockPyObj* f = (MockPyObj*)fn;
    va_list ap;
    va_start(ap, fn);
    int n = 0;
    char first[32] = "";
    for (;;) {
        void* p = va_arg(ap, void*);
        if (!p) break;
        if (n == 0) strncpy(first, ((MockPyObj*)p)->name, sizeof(first) - 1);
        n++;
    }
    va_end(ap);
    char buf[64];
    snprintf(buf, sizeof(buf), "multi:%s(%d:%s)", f ? f->name : "?", n, first);
    return make_obj(3, buf);
}

const char* mock_py_repr(void* p) {
    MockPyObj* o = (MockPyObj*)p;
    if (!o) return "NULL";
    if (o->kind == 4 && o->count == 2) {
        static char buf[128];
        MockPyObj* i0 = (MockPyObj*)o->items[0];
        MockPyObj* i1 = (MockPyObj*)o->items[1];
        snprintf(buf, sizeof(buf), "[%s,%s]", i0 ? i0->name : "?", i1 ? i1->name : "?");
        return buf;
    }
    if (o->kind == 5 && o->count == 3) {
        static char buf[128];
        MockPyObj* i0 = (MockPyObj*)o->items[0];
        MockPyObj* i1 = (MockPyObj*)o->items[1];
        MockPyObj* i2 = (MockPyObj*)o->items[2];
        snprintf(buf, sizeof(buf), "(%s,%s,%s)", i0 ? i0->name : "?", i1 ? i1->name : "?", i2 ? i2->name : "?");
        return buf;
    }
    return o->name;
}
`,
		"pymath/pymath.go": `package pymath

import (
	"sync/atomic"
	"unsafe"
)

type PyObject struct{}

//go:linkname pyImportModule C.PyImport_ImportModule
func pyImportModule(name *byte) *PyObject

//go:linkname pyGetAttr C.PyObject_GetAttrString
func pyGetAttr(mod *PyObject, name *byte) *PyObject

//go:linkname pyUnicodeFromStringAndSize C.PyUnicode_FromStringAndSize
func pyUnicodeFromStringAndSize(s *byte, n int) *PyObject

//go:linkname pyListNew C.PyList_New
func pyListNew(n int) *PyObject

//go:linkname pyListSetItem C.PyList_SetItem
func pyListSetItem(list *PyObject, idx int, item *PyObject) int32

//go:linkname pyTupleNew C.PyTuple_New
func pyTupleNew(n int) *PyObject

//go:linkname pyTupleSetItem C.PyTuple_SetItem
func pyTupleSetItem(tup *PyObject, idx int, item *PyObject) int32

//go:linkname pyCallNoArgs C.PyObject_CallNoArgs
func pyCallNoArgs(fn *PyObject) *PyObject

//go:linkname pyCallOneArg C.PyObject_CallOneArg
func pyCallOneArg(fn, a0 *PyObject) *PyObject

//go:linkname pyCallObjArgs C.PyObject_CallFunctionObjArgs
func pyCallObjArgs(fn *PyObject, __llgo_va_list ...any) *PyObject

//go:linkname cStrlen C.strlen
func cStrlen(p *byte) uintptr

//go:linkname MockRepr C.mock_py_repr
func MockRepr(p unsafe.Pointer) *byte

func CStr(s string) *byte { return unsafe.StringData(s + "\x00") }

var (
	modMath atomic.Pointer[PyObject]
	fnPi    atomic.Pointer[PyObject]
	fnSqrt  atomic.Pointer[PyObject]
	fnHypot atomic.Pointer[PyObject]
)

func getMathMod() *PyObject {
	if m := modMath.Load(); m != nil {
		return m
	}
	m := pyImportModule(CStr("math"))
	modMath.Store(m)
	return m
}

func getAttr(cache *atomic.Pointer[PyObject], name string) *PyObject {
	if fn := cache.Load(); fn != nil {
		return fn
	}
	fn := pyGetAttr(getMathMod(), CStr(name))
	cache.Store(fn)
	return fn
}

func Pi() *PyObject { return pyCallNoArgs(getAttr(&fnPi, "pi")) }

func Sqrt(x *PyObject) *PyObject { return pyCallOneArg(getAttr(&fnSqrt, "sqrt"), x) }

func Hypot(a, b *PyObject) *PyObject {
	return pyCallObjArgs(getAttr(&fnHypot, "hypot"), a, b, (*PyObject)(nil))
}

func PyStr(s string) *PyObject {
	return pyUnicodeFromStringAndSize(unsafe.StringData(s), len(s))
}

func PyList(elems ...*PyObject) *PyObject {
	lst := pyListNew(len(elems))
	for i, e := range elems {
		pyListSetItem(lst, i, e)
	}
	return lst
}

func PyTuple(elems ...*PyObject) *PyObject {
	tup := pyTupleNew(len(elems))
	for i, e := range elems {
		pyTupleSetItem(tup, i, e)
	}
	return tup
}

func Advance[T any, I ~int | ~uintptr](ptr *T, offset I) *T {
	return (*T)(unsafe.Add(unsafe.Pointer(ptr), uintptr(offset)*unsafe.Sizeof(*ptr)))
}

func Index[T any, I ~int | ~uintptr](ptr *T, offset I) T {
	return *Advance(ptr, offset)
}

func AllocCStr(s string) *byte {
	b := make([]byte, len(s)+1)
	copy(b, s)
	return &b[0]
}

func GoString(cstr *byte) string {
	if cstr == nil {
		return ""
	}
	return unsafe.String(cstr, cStrlen(cstr))
}

func GoStringN(cstr *byte, n int) string {
	if cstr == nil || n <= 0 {
		return ""
	}
	return unsafe.String(cstr, n)
}

func GoStringData(s string) *byte { return unsafe.StringData(s) }
`,
		"main.go": `package main

import (
	"unsafe"

	"example.com/pyintr/pymath"
)

func main() {
	// 1. Standard unsafe.Add pointer arithmetic
	arr := [4]int32{10, 20, 30, 42}
	p0 := &arr[0]
	p2 := pymath.Advance(p0, 2)
	if *p2 != 30 {
		panic("advance failed")
	}
	if pymath.Index(p0, 3) != 42 {
		panic("index failed")
	}
	if v := pymath.Index(p2, -1); v != 20 {
		panic("negative index failed")
	}

	// 2. Pure-Go AllocCStr, unsafe.StringData, unsafe.String
	dyn := "hello-" + "llgo2"
	cs := pymath.AllocCStr(dyn)
	s1 := pymath.GoString(cs)
	if s1 != "hello-llgo2" {
		panic("GoString mismatch: " + s1)
	}
	s2 := pymath.GoStringN(cs, 5)
	if s2 != "hello" {
		panic("GoStringN mismatch: " + s2)
	}
	if pymath.GoStringData(s1) != cs {
		panic("GoStringData pointer mismatch")
	}
	if pymath.GoString(nil) != "" {
		panic("GoString(nil) expected empty")
	}

	// 3. Pure-Go Python library pattern (sibling mockpy.c + atomic.Pointer cache + Go variadic List/Tuple)
	r0 := pymath.Pi()
	if got := pymath.GoString(pymath.MockRepr(unsafe.Pointer(r0))); got != "noarg:math.pi" {
		panic("PyObject_CallNoArgs failed: " + got)
	}
	r1 := pymath.Sqrt(pymath.PyStr("9"))
	if got := pymath.GoString(pymath.MockRepr(unsafe.Pointer(r1))); got != "onearg:math.sqrt(9)" {
		panic("PyObject_CallOneArg failed: " + got)
	}
	r2 := pymath.Hypot(pymath.PyStr("3"), pymath.PyStr("4"))
	if got := pymath.GoString(pymath.MockRepr(unsafe.Pointer(r2))); got != "multi:math.hypot(2:3)" {
		panic("PyObject_CallFunctionObjArgs failed: " + got)
	}
	lst := pymath.PyList(pymath.PyStr("a"), pymath.PyStr("b"))
	if got := pymath.GoString(pymath.MockRepr(unsafe.Pointer(lst))); got != "[a,b]" {
		panic("PyList failed: " + got)
	}
	tup := pymath.PyTuple(pymath.PyStr("x"), pymath.PyStr("y"), pymath.PyStr("z"))
	if got := pymath.GoString(pymath.MockRepr(unsafe.Pointer(tup))); got != "(x,y,z)" {
		panic("PyTuple failed: " + got)
	}
	println("py-and-intrinsics=PASS")
}
`,
	}
	out, _ := buildAndRunModule(t, files, backend.OptO2)
	if !strings.Contains(out, "py-and-intrinsics=PASS") {
		t.Fatalf("unexpected output: %q", out)
	}
}

func TestM32CgoBindingsModeEndToEnd(t *testing.T) {
	t.Setenv("CGO_ENABLED", "bindings")
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	ldr := driver.NewLoader(&driver.ModuleInfo{GoVersion: "go1.26"}, runtime.GOROOT(), spec, nil)
	if !ldr.Tags["cgobindings"] || ldr.Tags["cgo"] {
		t.Fatalf("expected cgobindings=true, cgo=false under CGO_ENABLED=bindings, got cgobindings=%v cgo=%v",
			ldr.Tags["cgobindings"], ldr.Tags["cgo"])
	}

	// Ensure ModeBindings works cleanly even when CC is /usr/bin/false (zero C compiler needed for C bindings)!
	files := map[string]string{
		"go.mod": "module example.com/binde2e\n\ngo 1.26\n",
		"main.go": `//go:build cgobindings

package main

/*
#include <stdlib.h>
int abs(int x);
*/
import "C"

func main() {
	v := int(C.abs(C.int(-42)))
	if v != 42 {
		panic("C.abs(-42) mismatch")
	}
	println("cgobindings=", v)
}
`,
	}
	out, _ := buildAndRunModule(t, files, backend.OptO2)
	if !strings.Contains(out, "cgobindings= 42") {
		t.Fatalf("unexpected output: %q", out)
	}
}

func TestM32RuntimeProfilingAPIs(t *testing.T) {
	files := map[string]string{
		"go.mod": "module example.com/proftest\n\ngo 1.26\n",
		"main.go": `package main

import (
	"bytes"
	"runtime"
	"runtime/pprof"
	"sync"
	"time"
)

func main() {
	runtime.SetCgoTraceback(0, nil, nil, nil)

	// 1. ThreadCreateProfile
	var trecs [8]runtime.StackRecord
	tn, tok := runtime.ThreadCreateProfile(trecs[:])
	if !tok || tn < 1 || len(trecs[0].Stack()) == 0 {
		panic("ThreadCreateProfile failed")
	}

	// 2. GoroutineProfile
	var grecs [16]runtime.StackRecord
	gn, gok := runtime.GoroutineProfile(grecs[:])
	if !gok || gn < 1 || len(grecs[0].Stack()) == 0 {
		panic("GoroutineProfile failed")
	}

	// 3. BlockProfile via channel contention
	runtime.SetBlockProfileRate(1)
	ch := make(chan int)
	go func() {
		time.Sleep(5 * time.Millisecond)
		ch <- 7
	}()
	if <-ch != 7 {
		panic("chan failed")
	}
	var brecs [16]runtime.BlockProfileRecord
	bn, bok := runtime.BlockProfile(brecs[:])
	if !bok || bn < 1 || brecs[0].Count < 1 || brecs[0].Cycles < 1 {
		panic("BlockProfile failed")
	}

	// 4. MutexProfile via sync.Mutex contention
	prev := runtime.SetMutexProfileFraction(1)
	_ = prev
	var mu sync.Mutex
	mu.Lock()
	done := make(chan struct{})
	go func() {
		mu.Lock()
		mu.Unlock()
		close(done)
	}()
	time.Sleep(5 * time.Millisecond)
	mu.Unlock()
	<-done
	var mrecs [16]runtime.BlockProfileRecord
	mn, mok := runtime.MutexProfile(mrecs[:])
	if !mok || mn < 1 || mrecs[0].Count < 1 || mrecs[0].Cycles < 1 {
		panic("MutexProfile failed")
	}

	// 5. runtime/pprof.Lookup outputs valid data for goroutine, block, mutex
	for _, name := range []string{"goroutine", "block", "mutex", "threadcreate"} {
		p := pprof.Lookup(name)
		if p == nil {
			panic("missing pprof lookup: " + name)
		}
		var buf bytes.Buffer
		if err := p.WriteTo(&buf, 1); err != nil {
			panic("pprof WriteTo failed: " + err.Error())
		}
		if buf.Len() == 0 {
			panic("empty pprof output for: " + name)
		}
	}
	println("profiling=PASS", tn, gn, bn, mn)
}
`,
	}
	out, _ := buildAndRunModule(t, files, backend.OptO2)
	if !strings.Contains(out, "profiling=PASS") {
		t.Fatalf("unexpected profiling output: %q", out)
	}
	t.Logf("Runtime profiling output: %s", strings.TrimSpace(out))
}

func TestM32GoWorkWorkspaceRootEndToEnd(t *testing.T) {
	wsDir := t.TempDir()
	modA := filepath.Join(wsDir, "moda")
	modB := filepath.Join(wsDir, "modb")
	if err := os.MkdirAll(modA, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(modB, 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(wsDir, "go.work"), []byte("go 1.24\n\nuse (\n\t./moda\n\t./modb\n)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modA, "go.mod"), []byte("module example.com/moda\n\ngo 1.22\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modA, "a.go"), []byte("package moda\nfunc Answer() int { return 99 }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modB, "go.mod"), []byte("module example.com/modb\n\ngo 1.22\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modB, "main.go"), []byte("package main\nimport \"example.com/moda\"\nfunc main() { println(\"work-val:\", moda.Answer()) }\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	t.Setenv("GOWORK", filepath.Join(wsDir, "go.work"))
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	beCore, err := llvm.New(spec, backend.OptO0, false)
	if err != nil {
		t.Fatal(err)
	}
	be := router.New(router.ModeLLVM, beCore, "llvm-22")
	defer be.Close()

	wd, _ := os.Getwd()
	rootDir := filepath.Clean(filepath.Join(wd, "..", ".."))
	outBin := filepath.Join(wsDir, "app.out")
	if runtime.GOOS == "windows" {
		outBin += ".exe"
	}
	_, err = driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  wsDir,
		EntryPkg:   "./modb",
		GOROOT:     runtime.GOROOT(),
		Target:     spec,
		Backend:    be,
		Opts:       backend.Options{OptLevel: backend.OptO0, EmitObject: true},
		CacheDir:   sharedTestCacheDir(t),
		RuntimeC:   filepath.Join(rootDir, "runtime", "c", "llgo2_rt.c"),
		OutputPath: outBin,
	})
	if err != nil {
		t.Fatalf("BuildModule on workspace root failed: %v", err)
	}
	out, err := exec.Command(outBin).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "work-val: 99") {
		t.Fatalf("expected work-val: 99, got err=%v out=%q", err, string(out))
	}
}
