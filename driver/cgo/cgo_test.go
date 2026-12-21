package cgo

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sync"
	"testing"

	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/target"
)

func TestParseDirectives(t *testing.T) {
	spec, _ := target.Resolve("darwin", "arm64", "")
	srcs := []frontend.SourceFile{{
		Name: "a.go",
		Src: `package demo
// #cgo CFLAGS: -I./include -O2
// #cgo darwin LDFLAGS: -framework CoreFoundation
// #cgo linux LDFLAGS: -lrt
// #cgo pkg-config: zlib
// #cgo noescape fill_buf
// #cgo nocallback fill_buf
import "C"
`,
	}}
	if !HasImportC(srcs) {
		t.Fatalf("expected HasImportC=true")
	}
	d := ParseDirectives(srcs, spec)
	if !reflect.DeepEqual(d.CFLAGS, []string{"-I./include", "-O2"}) {
		t.Fatalf("unexpected CFLAGS: %v", d.CFLAGS)
	}
	if !reflect.DeepEqual(d.LDFLAGS, []string{"-framework", "CoreFoundation"}) {
		t.Fatalf("unexpected LDFLAGS: %v", d.LDFLAGS)
	}
	if !reflect.DeepEqual(d.PkgConfig, []string{"zlib"}) {
		t.Fatalf("unexpected PkgConfig: %v", d.PkgConfig)
	}
	if !d.NoEscape["fill_buf"] || !d.NoCallback["fill_buf"] {
		t.Fatalf("expected noescape & nocallback for fill_buf, got noescape=%v nocallback=%v", d.NoEscape, d.NoCallback)
	}
}

func TestProcessClassicCgo(t *testing.T) {
	dir := t.TempDir()
	src := `package cgodemo

/*
static int add_c(int a, int b) { return a + b; }
*/
import "C"

func Add(a, b int) int {
	return int(C.add_c(C.int(a), C.int(b)))
}
`
	fPath := filepath.Join(dir, "add.go")
	if err := os.WriteFile(fPath, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	spec, _ := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	res, err := Process(Request{
		PkgPath:  "example.com/cgodemo",
		PkgDir:   dir,
		GOROOT:   runtime.GOROOT(),
		Target:   spec,
		Sources:  []frontend.SourceFile{{Name: fPath, Src: src}},
		CacheDir: filepath.Join(dir, "cache"),
		Mode:     ModeClassic,
	})
	if err != nil {
		t.Fatalf("cgo Process failed: %v", err)
	}
	if len(res.GoSources) < 2 {
		t.Fatalf("expected _cgo_gotypes.go + add.cgo1.go, got %d files", len(res.GoSources))
	}
	if len(res.ObjFiles) < 1 {
		t.Fatalf("expected compiled C wrapper .o files, got %d", len(res.ObjFiles))
	}
	for _, sf := range res.GoSources {
		if containsStr(sf.Src, "_llgo2_register_cgo_cb_tramp") {
			t.Fatalf("callback-free cgo package unexpectedly registered cgo callback trampoline in %s", sf.Name)
		}
	}
}

func TestProcessClassicCgoConcurrentCache(t *testing.T) {
	dir := t.TempDir()
	cacheDir := filepath.Join(dir, "shared-cache")
	src := `package cgodemo

/*
static int mul_c(int a, int b) { return a * b; }
*/
import "C"

func Mul(a, b int) int {
	return int(C.mul_c(C.int(a), C.int(b)))
}
`
	fPath := filepath.Join(dir, "mul.go")
	if err := os.WriteFile(fPath, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	spec, _ := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	req := Request{
		PkgPath:  "example.com/cgodemo",
		PkgDir:   dir,
		GOROOT:   runtime.GOROOT(),
		Target:   spec,
		Sources:  []frontend.SourceFile{{Name: fPath, Src: src}},
		CacheDir: cacheDir,
		Mode:     ModeClassic,
	}
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := Process(req)
			if err != nil {
				errs <- err
				return
			}
			if len(res.GoSources) < 2 || len(res.ObjFiles) < 1 {
				errs <- os.ErrInvalid
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent cgo.Process failed: %v", err)
	}
	// Verify second cached invocation succeeds cleanly from published dir.
	res, err := Process(req)
	if err != nil {
		t.Fatalf("cached cgo.Process failed: %v", err)
	}
	if len(res.GoSources) < 2 || len(res.ObjFiles) < 1 {
		t.Fatalf("unexpected cached cgo result: go=%d obj=%d", len(res.GoSources), len(res.ObjFiles))
	}
}

func TestRewriteGotypesFrameAlignment(t *testing.T) {
	in := `//go:cgo_unsafe_args
func _C2func_wrap(p0 _Ctype_int) (r1 _Ctype_int, r2 error) {
	errno := _cgo_runtime_cgocall(_cgo_abc_C2func_wrap, uintptr(unsafe.Pointer(&p0)))
	if errno != 0 { r2 = syscall.Errno(errno) }
	return
}`
	out := RewriteGotypes(in)
	for _, want := range []string{"_cgo_frame", "_ [0]uintptr", "r1 _Ctype_int", "r2 = syscall.Errno(errno)", "r1 = _cgo_frame.res.r1"} {
		if !containsStr(out, want) {
			t.Fatalf("expected %q in rewritten gotypes:\n%s", want, out)
		}
	}
}

func containsStr(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestRewriteCgo2CStructReturnAndVoidDirectFastPath(t *testing.T) {
	csrc := `
CGO_NO_SANITIZE_THREAD
void
_cgo_demo_Cfunc_pair_fn(void *v)
{
	struct {
		int p0;
		struct {
			int a;
			int b;
		} r;
	} * _cgo_a = v;
	_cgo_tsan_acquire();
	_cgo_a->r = pair_fn(_cgo_a->p0);
	_cgo_tsan_release();
}

CGO_NO_SANITIZE_THREAD
void
_cgo_demo_Cfunc_poke(void *v)
{
	_cgo_tsan_acquire();
	poke();
	_cgo_tsan_release();
}
`
	aug, funcs := RewriteCgo2C(csrc)
	if _, ok := funcs["_cgo_demo_Cfunc_pair_fn"]; !ok {
		t.Fatalf("expected inline struct return wrapper to generate direct C entry:\n%s", aug)
	}
	if f, ok := funcs["_cgo_demo_Cfunc_poke"]; !ok || f.NumParams != 0 || f.HasRet {
		t.Fatalf("expected 0-arg void C function direct entry, got ok=%v info=%+v", ok, f)
	}

	gotypes := `//go:cgo_unsafe_args
func _Cfunc_pair_fn(p0 _Ctype_int) (r1 _Ctype_struct_pair) {
	r1 = _cgo_runtime_cgocall(_cgo_demo_Cfunc_pair_fn, uintptr(unsafe.Pointer(&p0)))
	return
}

//go:cgo_unsafe_args
func _Cfunc_poke() {
	_cgo_runtime_cgocall(_cgo_demo_Cfunc_poke, 0)
	return
}`
	rewritten := RewriteGotypesDirect(gotypes, funcs, Directives{})
	if containsStr(rewritten, "_cgo_runtime_cgocall") {
		t.Fatalf("expected ZERO _cgo_runtime_cgocall fallback in direct rewrite:\n%s", rewritten)
	}
}

func TestModeBindingsFallbackZeroCC(t *testing.T) {
	t.Setenv("CC", "/usr/bin/false")
	dir := t.TempDir()
	src := `package binddemo

/*
#include <stdlib.h>
int abs(int x);
*/
import "C"

func AbsVal(v int) int {
	return int(C.abs(C.int(v)))
}
`
	fPath := filepath.Join(dir, "abs.go")
	if err := os.WriteFile(fPath, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	spec, _ := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	res, err := Process(Request{
		PkgPath: "example.com/binddemo",
		PkgDir:  dir,
		GOROOT:  runtime.GOROOT(),
		Target:  spec,
		Sources: []frontend.SourceFile{{Name: fPath, Src: src}},
		Mode:    ModeBindings,
	})
	if err != nil {
		t.Fatalf("ModeBindings failed with CC=/usr/bin/false: %v", err)
	}
	if len(res.ObjFiles) != 0 {
		t.Fatalf("ModeBindings expected 0 compiled C object files, got %d", len(res.ObjFiles))
	}
	foundLinkname := false
	for _, sf := range res.GoSources {
		if containsStr(sf.Src, "//go:linkname _Cfunc_abs C.abs") {
			foundLinkname = true
		}
	}
	if !foundLinkname {
		t.Fatalf("expected generated //go:linkname _Cfunc_abs C.abs in GoSources")
	}
}

func TestParseDirectivesMultilineBlockComment(t *testing.T) {
	spec, _ := target.Resolve("darwin", "arm64", "")
	srcs := []frontend.SourceFile{{
		Name: "pymod.go",
		Src: `package pymod
/*
#cgo pkg-config: python3-embed
 * #cgo CFLAGS: -DFOO=1
#cgo CPPFLAGS: -I/opt/py/include
#include <Python.h>
*/
import "C"
`,
	}}
	d := ParseDirectives(srcs, spec)
	if !reflect.DeepEqual(d.PkgConfig, []string{"python3-embed"}) {
		t.Fatalf("unexpected PkgConfig: %v", d.PkgConfig)
	}
	if !reflect.DeepEqual(d.CFLAGS, []string{"-DFOO=1"}) {
		t.Fatalf("unexpected CFLAGS: %v", d.CFLAGS)
	}
	if !reflect.DeepEqual(d.CPPFLAGS, []string{"-I/opt/py/include"}) {
		t.Fatalf("unexpected CPPFLAGS: %v", d.CPPFLAGS)
	}
}

func TestRewriteCgo1Go(t *testing.T) {
	in := `// Code generated by cmd/cgo; DO NOT EDIT.

//line /tmp/adapter.go:1:1
package native

import _ "unsafe"
import "unsafe"

func EnterTrapped(a uintptr, p unsafe.Pointer) int64 {
	return int64(func() _Ctype_int64_t{ var _cgo0 _Ctype_uintptr_t = _Ctype_uintptr_t /*line :10:20*/(a); _cgo1 := /*line :10:30*/(*_Ctype_trap_t)(p); _cgoCheckPointer(_cgo1, nil); return /*line :10:50*/_Cfunc_wasmvm_enter_trapped(_cgo0, _cgo1); }())
}

func WithErrno(p unsafe.Pointer) (_Ctype_int, error) {
	return func() (_Ctype_int, error) { _cgo0 := (*_Ctype_char)(p); _cgoCheckPointer(_cgo0, nil); return _C2func_do_io(_cgo0) }()
}

func VoidCall(p unsafe.Pointer) {
	func() { _cgo0 := (*_Ctype_char)(p); _cgoCheckPointer(_cgo0, nil); _Cfunc_do_void(_cgo0) }()
}

func WithBase(h *Holder) int64 {
	return int64(func() _Ctype_int64_t { _cgoBase0 := h; _cgo0 := &_cgoBase0.X; _cgoCheckPointer(_cgo0, _cgoBase0); return _Cfunc_touch(_cgo0) }())
}
`
	got := RewriteCgo1Go(in)
	for _, want := range []string{
		"return int64(_Cfunc_wasmvm_enter_trapped(_Ctype_uintptr_t /*line :10:20*/(a), (*_Ctype_trap_t)(p)))",
		"return _C2func_do_io((*_Ctype_char)(p))",
		"\t_Cfunc_do_void((*_Ctype_char)(p))",
		// Complex _cgoBase0 wrapper must be preserved verbatim for backend AlwaysInline.
		"_cgoBase0 := h; _cgo0 := &_cgoBase0.X; _cgoCheckPointer(_cgo0, _cgoBase0);",
	} {
		if !containsStr(got, want) {
			t.Fatalf("RewriteCgo1Go missing %q in:\n%s", want, got)
		}
	}
}

func TestHasImportCParenthesizedAndCgoUnsafePreserved(t *testing.T) {
	srcs := []frontend.SourceFile{{
		Name: "omit.go",
		Src: `package sqlite3

import (
	"C"
)
`,
	}}
	if !HasImportC(srcs) {
		t.Fatalf("HasImportC failed to detect parenthesized import (\"C\")")
	}
	// Ensure comments/strings mentioning "C" do not false-positive.
	nonC := []frontend.SourceFile{{
		Name: "plain.go",
		Src: `package plain
// import "C"
const s = "C"
`,
	}}
	if HasImportC(nonC) {
		t.Fatalf("HasImportC false-positive on comment/string mentioning \"C\"")
	}
	// Ensure RewriteCgo1Go pins _cgo_unsafe when unwrapping removes its last use.
	in := `package sqlite3
import _cgo_unsafe "unsafe"
func f(p *_Ctype_char) {
	func() { _cgo0 := p; _cgoCheckPointer(_cgo0, nil); _Cfunc_foo(_cgo0) }()
}
`
	got := RewriteCgo1Go(in)
	if !containsStr(got, "var _ = _cgo_unsafe.Pointer(nil)") {
		t.Fatalf("RewriteCgo1Go failed to pin unused _cgo_unsafe:\n%s", got)
	}
}

func TestRewriteCgo2CZeroOverheadWhenFenceDisabled(t *testing.T) {
	csrc := `
CGO_NO_SANITIZE_THREAD
void
_cgo_demo_Cfunc_hot_work(void *v)
{
	struct {
		int p0;
		int r;
	} * _cgo_a = v;
	_cgo_tsan_acquire();
	_cgo_a->r = hot_work(_cgo_a->p0);
	_cgo_tsan_release();
}

CGO_NO_SANITIZE_THREAD
void
_cgo_demo_Cfunc_cb_work(void *v)
{
	struct {
		int p0;
		int r;
	} * _cgo_a = v;
	_cgo_tsan_acquire();
	_cgo_a->r = cb_work(_cgo_a->p0);
	_cgo_tsan_release();
}
`
	// 1. enableFence=false (normal callback-free program): LITERAL ZERO fence preamble/branches/setjmp!
	noFence, funcs0 := RewriteCgo2CWithOptions(csrc, false, nil)
	if len(funcs0) != 2 {
		t.Fatalf("expected 2 direct funcs, got %d", len(funcs0))
	}
	for _, forbidden := range []string{"LLGO2_CGO_HAS_FENCE", "_llgo2_site_", "_llgo2_fence_", "__llgo2_c_fence_safe_token", "setjmp"} {
		if containsStr(noFence, forbidden) {
			t.Fatalf("enableFence=false unexpectedly emitted %q:\n%s", forbidden, noFence)
		}
	}

	// 2. enableFence=true with #cgo nocallback hot_work: only cb_work gets fenced; hot_work stays 0-overhead!
	withFence, funcs1 := RewriteCgo2CWithOptions(csrc, true, map[string]bool{"hot_work": true})
	if len(funcs1) != 2 {
		t.Fatalf("expected 2 direct funcs, got %d", len(funcs1))
	}
	if !containsStr(withFence, "_llgo2_fence__cgo_demo_Cfunc_cb_work") {
		t.Fatalf("expected fence wrapper for cb_work:\n%s", withFence)
	}
	if containsStr(withFence, "_llgo2_fence__cgo_demo_Cfunc_hot_work") || containsStr(withFence, "_llgo2_site__cgo_demo_Cfunc_hot_work") {
		t.Fatalf("#cgo nocallback hot_work must not emit fence wrapper:\n%s", withFence)
	}
}
