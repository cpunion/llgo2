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
	"github.com/xgo-dev/llgo2/backend/llvm"
	"github.com/xgo-dev/llgo2/driver"
	"github.com/xgo-dev/llgo2/target"
)

type m48IRCaptureBackend struct {
	*llvm.Backend
	targetPkg string
	ir        string
}

func (c *m48IRCaptureBackend) CompileUnit(u *backend.Unit, opts backend.Options) (*backend.Result, error) {
	res, err := c.Backend.CompileUnit(u, opts)
	if err == nil && res != nil && u != nil && u.PkgPath == c.targetPkg && res.IR != "" {
		c.ir += res.IR
	}
	return res, err
}

func TestM48LLGoExtensionsConvergence(t *testing.T) {
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}

	buildMod := func(t *testing.T, name string, files map[string]string, opt backend.OptLevel, lto bool, captureIRPkg string) (string, string, error) {
		t.Helper()
		modDir := t.TempDir()
		for rel, content := range files {
			p := filepath.Join(modDir, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		be, err := llvm.New(spec, opt, lto)
		if err != nil {
			t.Fatal(err)
		}
		defer be.Close()
		var useBe backend.Backend = be
		var capBe *m48IRCaptureBackend
		if captureIRPkg != "" {
			capBe = &m48IRCaptureBackend{Backend: be, targetPkg: captureIRPkg}
			useBe = capBe
		}
		outBin := filepath.Join(t.TempDir(), name+".bin")
		if runtime.GOOS == "windows" {
			outBin += ".exe"
		}
		_, err = driver.BuildModule(driver.BuildModuleRequest{
			ModuleDir:  modDir,
			EntryPkg:   ".",
			GOROOT:     runtime.GOROOT(),
			Target:     spec,
			Backend:    useBe,
			Opts:       backend.Options{OptLevel: opt, EmitIR: captureIRPkg != "", EmitObject: true, EnableLTO: lto},
			CacheDir:   sharedTestCacheDir(t),
			RuntimeC:   filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c"),
			OutputPath: outBin,
		})
		ir := ""
		if capBe != nil {
			ir = capBe.ir
		}
		return outBin, ir, err
	}

	runBin := func(t *testing.T, bin string) string {
		t.Helper()
		out, err := exec.Command(bin).CombinedOutput()
		if err != nil {
			t.Fatalf("run %s failed: %v\n%s", bin, err, string(out))
		}
		return string(out)
	}

	// 1. Batch 2: Pure-Go `func CStr(s string) *byte { return unsafe.StringData(s + "\x00") }`
	//    must inline (both intra-package and cross-package) and constant-fold into a
	//    compile-time `.rodata` constant with ZERO calls to `__llgo2_str_concat` and ZERO heap allocs!
	t.Run("cstr_inline_const_fold_and_zero_alloc", func(t *testing.T) {
		files := map[string]string{
			"go.mod": "module example.com/cstrfold\n\ngo 1.25\n",
			"cutil/cutil.go": `package cutil

import "unsafe"

func CStr(s string) *byte {
	return unsafe.StringData(s + "\x00")
}
`,
			"main.go": `package main

import (
	"fmt"
	"runtime"
	"unsafe"

	"example.com/cstrfold/cutil"
)

//go:linkname cStrlen C.strlen
func cStrlen(p *byte) uintptr

//go:linkname cStrcmp C.strcmp
func cStrcmp(a, b *byte) int32

func localCStr(s string) *byte {
	return unsafe.StringData(s + "\x00")
}

//go:noinline
func checkFolded() uintptr {
	p1 := localCStr("hello-world")
	p2 := cutil.CStr("hello-world")
	pEmpty := cutil.CStr("")
	if cStrcmp(p1, p2) != 0 {
		panic("CStr content mismatch")
	}
	if cStrlen(p1) != 11 || cStrlen(p2) != 11 || cStrlen(pEmpty) != 0 {
		panic("CStr length mismatch")
	}
	if *pEmpty != 0 {
		panic("CStr empty not NUL")
	}
	return cStrlen(p1) + cStrlen(p2)
}

func main() {
	// Warm up runtime stats.
	if checkFolded() != 22 {
		panic("bad checkFolded")
	}
	runtime.GC()
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	var sum uintptr
	for i := 0; i < 1000; i++ {
		sum += checkFolded()
	}
	runtime.ReadMemStats(&m1)
	if sum != 22000 {
		panic("bad sum")
	}
	if m1.TotalAlloc != m0.TotalAlloc {
		panic(fmt.Sprintf("CStr allocated %d bytes across 1000 calls (want 0)", m1.TotalAlloc-m0.TotalAlloc))
	}
	fmt.Println("M48_CSTR_FOLD_OK")
}
`,
		}
		for _, tc := range []struct {
			name string
			opt  backend.OptLevel
		}{
			{"o1", backend.OptO1},
			{"o2", backend.OptO2},
			{"o3", backend.OptO3},
		} {
			t.Run(tc.name, func(t *testing.T) {
				bin, ir, err := buildMod(t, "cstr_"+tc.name, files, tc.opt, false, "example.com/cstrfold")
				if err != nil {
					t.Fatalf("build (%s) failed: %v", tc.name, err)
				}
				// Verify `checkFolded` in emitted IR contains ZERO calls to `__llgo2_str_concat`!
				fnIdx := strings.Index(ir, "define ")
				if fnIdx < 0 {
					t.Fatalf("missing IR output for %s", tc.name)
				}
				checkIdx := strings.Index(ir, "example.com/cstrfold.checkFolded")
				if checkIdx < 0 {
					t.Fatalf("missing example.com/cstrfold.checkFolded in IR (%s)", tc.name)
				}
				checkEnd := strings.Index(ir[checkIdx:], "\n}\n")
				if checkEnd < 0 {
					checkEnd = len(ir) - checkIdx
				}
				checkBody := ir[checkIdx : checkIdx+checkEnd]
				if strings.Contains(checkBody, "__llgo2_str_concat") {
					t.Fatalf("main.checkFolded (%s) failed to constant-fold CStr:\n%s", tc.name, checkBody)
				}
				if !strings.Contains(ir, `c"hello-world\00"`) {
					t.Fatalf("expected folded constant c\"hello-world\\00\" in IR (%s)", tc.name)
				}
				out := runBin(t, bin)
				if !strings.Contains(out, "M48_CSTR_FOLD_OK") {
					t.Fatalf("unexpected output (%s): %s", tc.name, out)
				}
			})
		}
	})

	// 2. Batch 3: Universal same-directory sibling native files (.c / .cpp) WITHOUT `import "C"`
	//    and WITHOUT `LLGoFiles`, filtered by *_GOOS / *_GOARCH suffixes and //go:build tags.
	t.Run("universal_sibling_native_files", func(t *testing.T) {
		wantArch := 0
		switch runtime.GOARCH {
		case "arm64":
			wantArch = 64
		case "amd64":
			wantArch = 86
		default:
			t.Skipf("unsupported arch %s for arch fixture", runtime.GOARCH)
		}
		wantOS := 0
		switch runtime.GOOS {
		case "darwin":
			wantOS = 10
		case "linux":
			wantOS = 20
		case "windows":
			wantOS = 30
		default:
			t.Skipf("unsupported os %s for os fixture", runtime.GOOS)
		}
		files := map[string]string{
			"go.mod": "module example.com/sibnative\n\ngo 1.25\n",
			"nat/common.c": `#include <stdint.h>
int32_t nat_common(void) { return 7; }
`,
			"nat/arch_arm64.c": `#include <stdint.h>
int32_t nat_arch(void) { return 64; }
`,
			"nat/arch_amd64.c": `#include <stdint.h>
int32_t nat_arch(void) { return 86; }
`,
			"nat/os_darwin.c": `#include <stdint.h>
int32_t nat_os(void) { return 10; }
`,
			"nat/os_linux.c": `#include <stdint.h>
int32_t nat_os(void) { return 20; }
`,
			"nat/os_windows.c": `#include <stdint.h>
int32_t nat_os(void) { return 30; }
`,
			"nat/tagged_on.c": `//go:build llgo2
#include <stdint.h>
int32_t nat_tagged(void) { return 5; }
`,
			"nat/tagged_off.c": `//go:build never_enabled_tag_xyz
#error "excluded by //go:build"
`,
			"nat/ignored_test.c": `#error "ignored *_test.c"
`,
			"nat/helper.cpp": `#include <stdint.h>
extern "C" int32_t nat_cpp_mul(int32_t a, int32_t b) { return a * b; }
`,
			"nat/nat.go": `package nat

import _ "unsafe"

//go:linkname Common C.nat_common
func Common() int32

//go:linkname Arch C.nat_arch
func Arch() int32

//go:linkname OS C.nat_os
func OS() int32

//go:linkname Tagged C.nat_tagged
func Tagged() int32

//go:linkname CppMul C.nat_cpp_mul
func CppMul(a, b int32) int32
`,
			"main.go": `package main

import (
	"fmt"

	"example.com/sibnative/nat"
)

func main() {
	fmt.Printf("M48_SIBLING_OK common=%d arch=%d os=%d tag=%d cpp=%d\n",
		nat.Common(), nat.Arch(), nat.OS(), nat.Tagged(), nat.CppMul(6, 7))
}
`,
		}
		bin, _, err := buildMod(t, "sibnative", files, backend.OptO2, false, "")
		if err != nil {
			t.Fatalf("build sibling native failed: %v", err)
		}
		out := runBin(t, bin)
		want := "M48_SIBLING_OK common=7 arch=" + string(rune('0'+wantArch/10)) + string(rune('0'+wantArch%10)) +
			" os=" + string(rune('0'+wantOS/10)) + string(rune('0'+wantOS%10)) + " tag=5 cpp=42"
		if !strings.Contains(out, want) {
			t.Fatalf("sibling native output mismatch:\ngot:  %q\nwant: %q", out, want)
		}
	})

	// 3. Batch 3: //go:linkname Go variable deduplication/coalescing, C. extern variable,
	//    //go:linkname f C.sym with Go body (C export), and //llgo:link with placeholder body.
	t.Run("linkname_vars_and_c_body_export", func(t *testing.T) {
		files := map[string]string{
			"go.mod": "module example.com/linkalign\n\ngo 1.25\n",
			"pkga/a.go": `package pkga

import "unsafe"

// Two zero-init Go linkname vars across pkga & pkgb coalesce to one shared slot.
//go:linkname ZeroA shared_go_zero_var
var ZeroA int64

// Static nonzero initializer in pkga wins over pkgb's zero-init declaration.
//go:linkname InitA shared_go_init_var
var InitA int64 = 42

func AddrZeroA() uintptr { return uintptr(unsafe.Pointer(&ZeroA)) }
func AddrInitA() uintptr { return uintptr(unsafe.Pointer(&InitA)) }
`,
			"pkgb/b.go": `package pkgb

import "unsafe"

//go:linkname ZeroB shared_go_zero_var
var ZeroB int64

//go:linkname InitB shared_go_init_var
var InitB int64

func AddrZeroB() uintptr { return uintptr(unsafe.Pointer(&ZeroB)) }
func AddrInitB() uintptr { return uintptr(unsafe.Pointer(&InitB)) }
`,
			"bridge.c": `#include <stdint.h>
int64_t my_c_global = 100;
extern int64_t go_exported_add(int64_t a, int64_t b);

int64_t c_call_go_and_add_global(int64_t x, int64_t y) {
    my_c_global += 5;
    return go_exported_add(x, y) + my_c_global;
}

int64_t c_real_sub(int64_t a, int64_t b) {
    return a - b;
}
`,
			"main.go": `package main

import (
	"fmt"
	_ "unsafe"

	"example.com/linkalign/pkga"
	"example.com/linkalign/pkgb"
)

//go:linkname cGlobal C.my_c_global
var cGlobal int64

//go:linkname goExportedAdd C.go_exported_add
func goExportedAdd(a, b int64) int64 {
	return a*10 + b
}

//go:linkname cCallGo C.c_call_go_and_add_global
func cCallGo(x, y int64) int64

// //llgo:link requires placeholder Go body (ignored; calls C symbol).
//llgo:link cRealSub C.c_real_sub
func cRealSub(a, b int64) int64 { return -999 }

func main() {
	if pkga.AddrZeroA() != pkgb.AddrZeroB() {
		panic("coalesced zero-init Go linkname vars have different addresses")
	}
	pkga.ZeroA = 77
	if pkgb.ZeroB != 77 {
		panic("coalesced zero-init Go linkname var value mismatch")
	}
	if pkga.AddrInitA() != pkgb.AddrInitB() {
		panic("static-init + zero-init Go linkname vars have different addresses")
	}
	if pkgb.InitB != 42 || pkga.InitA != 42 {
		panic(fmt.Sprintf("static-init Go linkname var mismatch: a=%d b=%d", pkga.InitA, pkgb.InitB))
	}
	if cGlobal != 100 {
		panic(fmt.Sprintf("extern C global mismatch: got %d want 100", cGlobal))
	}
	// Call goExportedAdd directly from Go AND indirectly through C!
	if goExportedAdd(2, 3) != 23 {
		panic("direct Go call to goExportedAdd failed")
	}
	if got := cCallGo(3, 4); got != 139 { // 3*10+4 + 105 = 139
		panic(fmt.Sprintf("C->Go export call mismatch: got %d want 139", got))
	}
	if cGlobal != 105 {
		panic(fmt.Sprintf("extern C global after C mutation: got %d want 105", cGlobal))
	}
	if got := cRealSub(50, 8); got != 42 {
		panic(fmt.Sprintf("//llgo:link C call mismatch: got %d want 42", got))
	}
	fmt.Println("M48_LINKNAME_OK")
}
`,
		}
		bin, _, err := buildMod(t, "linkalign", files, backend.OptO2, false, "")
		if err != nil {
			t.Fatalf("build linkalign failed: %v", err)
		}
		out := runBin(t, bin)
		if !strings.Contains(out, "M48_LINKNAME_OK") {
			t.Fatalf("unexpected output: %s", out)
		}

		// Duplicate static nonzero initializers on the same Go linkname var must fail to link!
		dupFiles := map[string]string{
			"go.mod": "module example.com/dupinit\n\ngo 1.25\n",
			"pkga/a.go": `package pkga
import _ "unsafe"
//go:linkname A shared_dup_var
var A int64 = 11
`,
			"pkgb/b.go": `package pkgb
import _ "unsafe"
//go:linkname B shared_dup_var
var B int64 = 22
`,
			"main.go": `package main
import (
	"example.com/dupinit/pkga"
	"example.com/dupinit/pkgb"
)
func main() { println(pkga.A + pkgb.B) }
`,
		}
		if _, _, err := buildMod(t, "dupinit", dupFiles, backend.OptO2, false, ""); err == nil {
			t.Fatal("expected link failure for duplicate static nonzero initializers on same //go:linkname variable")
		}
	})

	// 4. Batch 4: Pure-Go Python variadic library pattern (`List(elems ...*Object)` /
	//    `Vectorcall(fn, args ...*Object)`) must stack-allocate the varargs backing array (0 GC allocs)!
	t.Run("pure_go_py_varargs_zero_alloc", func(t *testing.T) {
		files := map[string]string{
			"go.mod": "module example.com/pyzero\n\ngo 1.25\n",
			"py/mock.c": `#include <stdint.h>
static int64_t g_objs[8] = {10, 20, 30, 40, 50, 60, 70, 80};
void* mock_elem(int64_t idx) { return &g_objs[idx & 7]; }
int64_t mock_vectorcall(void* fn, void** args, int64_t nargs) {
    int64_t sum = (int64_t)(intptr_t)fn;
    for (int64_t i = 0; i < nargs; i++) {
        sum += *(int64_t*)args[i];
    }
    return sum;
}
`,
			"py/py.go": `package py

import "unsafe"

type Object struct{}

//llgo:nonblocking
//go:linkname Elem C.mock_elem
func Elem(idx int64) *Object

//go:noescape
//llgo:nonblocking
//go:linkname cVectorcall C.mock_vectorcall
func cVectorcall(fn unsafe.Pointer, args **Object, nargs int64) int64

func Vectorcall(fn unsafe.Pointer, args ...*Object) int64 {
	var ptr **Object
	if len(args) > 0 {
		ptr = &args[0]
	}
	return cVectorcall(fn, ptr, int64(len(args)))
}
`,
			"main.go": `package main

import (
	"fmt"
	"runtime"
	"unsafe"

	"example.com/pyzero/py"
)

//go:noinline
func callOnce(a, b, c *py.Object) int64 {
	return py.Vectorcall(unsafe.Pointer(uintptr(5)), a, b, c)
}

func main() {
	a, b, c := py.Elem(0), py.Elem(1), py.Elem(2) // 10, 20, 30
	if got := callOnce(a, b, c); got != 65 {
		panic(fmt.Sprintf("bad vectorcall sum: %d", got))
	}
	runtime.GC()
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	var total int64
	for i := 0; i < 1000; i++ {
		total += callOnce(a, b, c)
	}
	runtime.ReadMemStats(&m1)
	if total != 65000 {
		panic("bad total")
	}
	if m1.TotalAlloc != m0.TotalAlloc {
		panic(fmt.Sprintf("pure-Go variadic Vectorcall allocated %d bytes (want 0)", m1.TotalAlloc-m0.TotalAlloc))
	}
	fmt.Println("M48_PY_VARARGS_ZERO_ALLOC_OK")
}
`,
		}
		bin, _, err := buildMod(t, "pyzero", files, backend.OptO2, false, "")
		if err != nil {
			t.Fatalf("build pyzero failed: %v", err)
		}
		out := runBin(t, bin)
		if !strings.Contains(out, "M48_PY_VARARGS_ZERO_ALLOC_OK") {
			t.Fatalf("unexpected output: %s", out)
		}
	})
}
