package llvm_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/backend/llvm"
	"github.com/xgo-dev/llgo2/driver"
	"github.com/xgo-dev/llgo2/target"
)

func TestM11ClassicCgoFullVsGo(t *testing.T) {
	// Mirrors llgo/test/cgo/cgo.go + llgo/test/cgo_string_test.go + //export callbacks + cgo.Handle.
	src := `package main

/*
#include <errno.h>
#include <stdlib.h>

typedef struct { int a; } s4;
typedef struct { int a; int b; } s8;
typedef struct { int a; int b; int c; } s12;
typedef struct { int a; int b; int c; int d; } s16;
typedef struct { int a; int b; int c; int d; int e; } s20;
typedef struct { double x; double y; } Pt;

static int c_add(int a, int b) {
	return a + b;
}

static int sum_structs(s4* a, s8* b, s12* c, s16* d, s20* e) {
	return a->a + b->a + b->b + c->a + c->b + c->c +
		d->a + d->b + d->c + d->d +
		e->a + e->b + e->c + e->d + e->e;
}

static Pt add_pt(Pt a, Pt b) {
	Pt r = { a.x + b.x, a.y + b.y };
	return r;
}

static int c_errno_wrap(int x) {
	if (x < 0) {
		errno = ERANGE;
		return -1;
	}
	errno = 0;
	return x + 1;
}

extern int goCallback(int v);
static int call_go_twice(int x) {
	return goCallback(x) + goCallback(x + 1);
}
*/
import "C"

import (
	"fmt"
	"runtime/cgo"
	"syscall"
	"unsafe"
)

//export goCallback
func goCallback(v C.int) C.int {
	return v*3 + 1
}

func main() {
	sumAdd := int(C.c_add(19, 23))

	a := C.s4{a: 1}
	b := C.s8{a: 1, b: 2}
	c := C.s12{a: 1, b: 2, c: 3}
	d := C.s16{a: 1, b: 2, c: 3, d: 4}
	e := C.s20{a: 1, b: 2, c: 3, d: 4, e: 5}
	sSum, sErr := C.sum_structs(&a, &b, &c, &d, &e)

	pt := C.add_pt(C.Pt{x: 1.5, y: 2.25}, C.Pt{x: 3.5, y: 4.75})

	rOk, eOk := C.c_errno_wrap(41)
	rBad, eBad := C.c_errno_wrap(-5)
	isErange := eBad == syscall.ERANGE

	cs := C.CString("hello-cgo")
	gs := C.GoString(cs)
	gsN := C.GoStringN(cs, 5)
	gb := C.GoBytes(unsafe.Pointer(cs), 5)
	C.free(unsafe.Pointer(cs))

	var nilChar *C.char
	nilStr := C.GoString(nilChar)

	mem := C.malloc(64)
	memOK := mem != nil
	C.free(mem)

	cbRes := int(C.call_go_twice(10))

	h := cgo.NewHandle("handle-ok")
	hv := h.Value().(string)
	h.Delete()

	fmt.Printf("add=%d ssum=%d serr=%t pt=%g,%g ok=%d,%t bad=%d,%t gs=%s/%s/%s nil=%d mem=%t cb=%d h=%s\n",
		sumAdd, int(sSum), sErr == nil, float64(pt.x), float64(pt.y),
		int(rOk), eOk == nil, int(rBad), isErange,
		gs, gsN, string(gb), len(nilStr), memOK, cbRes, hv)
}
`
	tmp := t.TempDir()
	pkgDir := filepath.Join(tmp, "app")
	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "go.mod"), []byte("module m11cgo\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	outBin := filepath.Join(tmp, "app_bin")
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	be, err := llvm.New(spec, backend.OptO2, true)
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()

	_, err = driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  pkgDir,
		EntryPkg:   ".",
		OutputPath: outBin,
		CacheDir:   filepath.Join(tmp, "cache"),
		Target:     spec,
		Backend:    be,
		GOROOT:     runtime.GOROOT(),
		RuntimeC:   runtimeCPath(t),
		Opts:       backend.Options{OptLevel: backend.OptO2},
	})
	if err != nil {
		t.Fatalf("llgo2 cgo BuildModule failed: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	gotBytes, err := exec.CommandContext(ctx, outBin).CombinedOutput()
	if err != nil {
		t.Fatalf("llgo2 cgo binary failed: %v\n%s", err, string(gotBytes))
	}

	goCmd := exec.CommandContext(ctx, "go", "run", ".")
	goCmd.Dir = pkgDir
	wantBytes, err := goCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go run cgo failed: %v\n%s", err, string(wantBytes))
	}
	if string(gotBytes) != string(wantBytes) {
		t.Fatalf("cgo output mismatch vs go run!\ngot:  %q\nwant: %q", string(gotBytes), string(wantBytes))
	}
	t.Logf("cgo verified byte-for-byte vs go run: %s", string(gotBytes))
}

func TestM11Go128CgoBindingsTrampolinePipeline(t *testing.T) {
	if runtime.GOARCH != "arm64" && runtime.GOARCH != "amd64" {
		t.Skip("trampoline test targets arm64/amd64")
	}
	// Exercises the exact Go 1.28 `cgo -binding` artifact shape:
	// _cgo_gotypes.go prototype + _cgo_trampolines.s Plan 9 assembly compiled
	// through github.com/cpunion/p9ir -> LLVM 22 alongside user Go code.
	var asmSrc string
	if runtime.GOARCH == "arm64" {
		asmSrc = `#include "textflag.h"
TEXT ·bindingAdd(SB),NOSPLIT,$0-24
	MOVD a+0(FP), R0
	MOVD b+8(FP), R1
	ADD  R1, R0, R0
	MOVD R0, ret+16(FP)
	RET
`
	} else {
		asmSrc = `#include "textflag.h"
TEXT ·bindingAdd(SB),NOSPLIT,$0-24
	MOVQ a+0(FP), AX
	ADDQ b+8(FP), AX
	MOVQ AX, ret+16(FP)
	RET
`
	}
	goSrc := `package main

import "fmt"

func bindingAdd(a, b int64) int64

func main() {
	fmt.Printf("binding=%d\n", bindingAdd(17, 25))
}
`
	tmp := t.TempDir()
	pkgDir := filepath.Join(tmp, "app")
	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(pkgDir, "go.mod"), []byte("module m11bind\n\ngo 1.24\n"), 0o644)
	_ = os.WriteFile(filepath.Join(pkgDir, "main.go"), []byte(goSrc), 0o644)
	_ = os.WriteFile(filepath.Join(pkgDir, "cgo_trampolines.s"), []byte(asmSrc), 0o644)

	outBin := filepath.Join(tmp, "app_bin")
	spec, _ := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	be, err := llvm.New(spec, backend.OptO2, true)
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()
	_, err = driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  pkgDir,
		EntryPkg:   ".",
		OutputPath: outBin,
		CacheDir:   filepath.Join(tmp, "cache"),
		Target:     spec,
		Backend:    be,
		GOROOT:     runtime.GOROOT(),
		RuntimeC:   runtimeCPath(t),
		Opts:       backend.Options{OptLevel: backend.OptO2},
	})
	if err != nil {
		t.Fatalf("bindings trampoline build failed: %v", err)
	}
	out, err := exec.Command(outBin).CombinedOutput()
	if err != nil {
		t.Fatalf("bindings trampoline run failed: %v\n%s", err, string(out))
	}
	if strings.ReplaceAll(string(out), "\r\n", "\n") != "binding=42\n" {
		t.Fatalf("got %q, want %q", string(out), "binding=42\n")
	}
}
