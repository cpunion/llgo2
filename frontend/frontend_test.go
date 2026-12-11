package frontend

import (
	"go/constant"
	"strings"
	"testing"

	"github.com/xgo-dev/llgo2/directive"
	"github.com/xgo-dev/llgo2/internal/gofront/types2"
	"github.com/xgo-dev/llgo2/target"
)

func TestGoVersionMatrix120To128(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}

	// Go 1.22 range-over-int must fail on go1.20 and succeed on go1.22 and go1.28.
	rangeIntSrc := `package p
func sum() int {
	s := 0
	for i := range 10 {
		s += i
	}
	return s
}
`
	if _, err := ParseAndCheck(Config{PkgPath: "p", GoVersion: "go1.20", Target: spec}, []SourceFile{{Name: "a.go", Src: rangeIntSrc}}); err == nil {
		t.Fatal("expected go1.20 to reject range over int")
	}
	if _, err := ParseAndCheck(Config{PkgPath: "p", GoVersion: "go1.22", Target: spec}, []SourceFile{{Name: "a.go", Src: rangeIntSrc}}); err != nil {
		t.Fatalf("expected go1.22 to accept range over int: %v", err)
	}

	// Go 1.23 range-over-func iterator.
	rangeFuncSrc := `package p
func seq(yield func(int) bool) {
	yield(1)
}
func run() int {
	s := 0
	for v := range seq {
		s += v
	}
	return s
}
`
	if _, err := ParseAndCheck(Config{PkgPath: "p", GoVersion: "go1.23", Target: spec}, []SourceFile{{Name: "a.go", Src: rangeFuncSrc}}); err != nil {
		t.Fatalf("expected go1.23 to accept range over func: %v", err)
	}

	// Go 1.24 generic type aliases.
	genAliasSrc := `package p
type Slice[T any] = []T
func mk() Slice[int] { return nil }
`
	if _, err := ParseAndCheck(Config{PkgPath: "p", GoVersion: "go1.20", Target: spec}, []SourceFile{{Name: "a.go", Src: genAliasSrc}}); err == nil {
		t.Fatal("expected go1.20 to reject generic type alias")
	}
	if _, err := ParseAndCheck(Config{PkgPath: "p", GoVersion: "go1.24", Target: spec}, []SourceFile{{Name: "a.go", Src: genAliasSrc}}); err != nil {
		t.Fatalf("expected go1.24 to accept generic type alias: %v", err)
	}

	// Go 1.26 new(expr) accepted up through go1.28.
	newExprSrc := `package p
func ptr() *int {
	return new(42)
}
`
	if _, err := ParseAndCheck(Config{PkgPath: "p", GoVersion: "go1.26", Target: spec}, []SourceFile{{Name: "a.go", Src: newExprSrc}}); err != nil {
		t.Fatalf("expected go1.26 to accept new(expr): %v", err)
	}
	if _, err := ParseAndCheck(Config{PkgPath: "p", GoVersion: "go1.28", Target: spec}, []SourceFile{{Name: "a.go", Src: newExprSrc}}); err != nil {
		t.Fatalf("expected go1.28 to accept new(expr): %v", err)
	}
}

func TestSinglePassLayoutAndUnsafeSizeof(t *testing.T) {
	src := `package p
import "unsafe"

//llgo:cdecl
type NativeCb func(int32) int32

//llgo:type C
type NativeCbAlias func(int32) int32

type GoCb func(int32) int32

type TrailingZero struct {
	X int64
	_ [0]byte
}

const (
	SizeNativeCb      = unsafe.Sizeof(NativeCb(nil))
	SizeNativeCbAlias = unsafe.Sizeof(NativeCbAlias(nil))
	SizeGoCb          = unsafe.Sizeof(GoCb(nil))
	SizeTrailing      = unsafe.Sizeof(TrailingZero{})
)
`
	// 1. Native darwin/arm64 (64-bit).
	arm64Spec, _ := target.Resolve("darwin", "arm64", "")
	cp, err := ParseAndCheck(Config{PkgPath: "p", GoVersion: "go1.24", Target: arm64Spec}, []SourceFile{{Name: "layout.go", Src: src}})
	if err != nil {
		t.Fatalf("darwin/arm64 check failed: %v", err)
	}
	assertConstInt(t, cp, "SizeNativeCb", 8)
	assertConstInt(t, cp, "SizeNativeCbAlias", 8)
	assertConstInt(t, cp, "SizeGoCb", 8)
	assertConstInt(t, cp, "SizeTrailing", 16) // 8 + 1 protective byte rounded to align 8

	// 2. WebAssembly J32 (4B physical pointer, 8B Go word).
	wasmSpec, _ := target.Resolve("js", "wasm", "")
	cpWasm, err := ParseAndCheck(Config{PkgPath: "p", GoVersion: "go1.24", Target: wasmSpec}, []SourceFile{{Name: "layout.go", Src: src}})
	if err != nil {
		t.Fatalf("js/wasm check failed: %v", err)
	}
	assertConstInt(t, cpWasm, "SizeNativeCb", 4)
	assertConstInt(t, cpWasm, "SizeNativeCbAlias", 4)
	assertConstInt(t, cpWasm, "SizeGoCb", 8)
	assertConstInt(t, cpWasm, "SizeTrailing", 16)

	// 3. //llgo:type C and //llgo:cdecl on non-function (struct) types must be rejected.
	badStructSrc := `package p
//llgo:type C
type BadStruct struct {
	X int32
}
`
	if _, err := ParseAndCheck(Config{PkgPath: "p", GoVersion: "go1.24", Target: arm64Spec}, []SourceFile{{Name: "bad.go", Src: badStructSrc}}); err == nil || !strings.Contains(err.Error(), "function types") {
		t.Fatalf("expected function-type-only error for //llgo:type C on struct, got: %v", err)
	}
}

func TestLLGoSemanticDeltaValidation(t *testing.T) {
	darwinSpec, _ := target.Resolve("darwin", "arm64", "")
	winSpec, _ := target.Resolve("windows", "386", "")

	// stdcall rejected on Darwin, accepted on Windows.
	stdcallSrc := `package p
import _ "unsafe"

//go:linkname Beep stdcall.MessageBeep
func Beep(u uint32) int32
`
	if _, err := ParseAndCheck(Config{PkgPath: "p", GoVersion: "go1.24", Target: darwinSpec}, []SourceFile{{Name: "s.go", Src: stdcallSrc}}); err == nil || !strings.Contains(err.Error(), "Windows") {
		t.Fatalf("expected Windows-only error for stdcall on darwin, got: %v", err)
	}
	if _, err := ParseAndCheck(Config{PkgPath: "p", GoVersion: "go1.24", Target: winSpec}, []SourceFile{{Name: "s.go", Src: stdcallSrc}}); err != nil {
		t.Fatalf("expected stdcall to succeed on windows/386, got: %v", err)
	}

	// Extern C variable with Go initializer must be rejected.
	badVarSrc := `package p
import _ "unsafe"

//go:linkname Counter C.native_counter
var Counter int32 = 1
`
	if _, err := ParseAndCheck(Config{PkgPath: "p", GoVersion: "go1.24", Target: darwinSpec}, []SourceFile{{Name: "v.go", Src: badVarSrc}}); err == nil || !strings.Contains(err.Error(), "initializer") {
		t.Fatalf("expected initializer rejection on extern C var, got: %v", err)
	}

	// Valid C allowlist + //llgo:nonblocking + llgo.asm + llgointernal.funcAddr + llvm.sqrt + Go vs C linkname vars.
	validSrc := `package p
import "unsafe"

//go:linkname Sqrt C.sqrt
func Sqrt(x float64) float64

//llgo:nonblocking
//go:linkname FastOp C.fast_op
func FastOp(x int32) int32

//go:linkname SlowStep C.sqlite3_step
func SlowStep(stmt uintptr) int32

//go:linkname Asm llgo.asm
func Asm(s string)

//go:linkname FuncAddr llgointernal.funcAddr
func FuncAddr(fn any) unsafe.Pointer

//go:linkname LLVMSqrt llvm.sqrt
func LLVMSqrt(x float64) float64

//go:linkname SharedGoVar other.shared_go_var
var SharedGoVar int64

//go:linkname ExternCVar C.my_c_var
var ExternCVar int64
`
	cp, err := ParseAndCheck(Config{PkgPath: "p", GoVersion: "go1.24", Target: darwinSpec}, []SourceFile{{Name: "ok.go", Src: validSrc}})
	if err != nil {
		t.Fatalf("expected valid LLGo declarations to pass, got: %v", err)
	}
	for fn, fm := range cp.Meta.FuncByObj {
		switch fn.Name() {
		case "Sqrt", "FastOp":
			if !fm.NonBlocking {
				t.Fatalf("%s expected NonBlocking=true", fn.Name())
			}
		case "SlowStep":
			if fm.NonBlocking {
				t.Fatalf("SlowStep must default to safe wrapped (NonBlocking=false)")
			}
		case "Asm":
			if fm.BuiltinOp != directive.BuiltinAsm {
				t.Fatalf("Asm expected BuiltinAsm, got %v", fm.BuiltinOp)
			}
		case "FuncAddr":
			if fm.BuiltinOp != directive.BuiltinFuncAddr {
				t.Fatalf("FuncAddr expected BuiltinFuncAddr, got %v", fm.BuiltinOp)
			}
		case "LLVMSqrt":
			if fm.LLVMIntrinsic == nil || fm.LLVMIntrinsic.BaseName != "llvm.sqrt" {
				t.Fatalf("LLVMSqrt expected llvm.sqrt intrinsic, got %+v", fm.LLVMIntrinsic)
			}
		}
	}
	for v, vm := range cp.Meta.VarByObj {
		switch v.Name() {
		case "SharedGoVar":
			if vm.Extern || !vm.CoalesceLink {
				t.Fatalf("SharedGoVar expected Extern=false CoalesceLink=true, got %+v", vm)
			}
		case "ExternCVar":
			if !vm.Extern || vm.CoalesceLink {
				t.Fatalf("ExternCVar expected Extern=true CoalesceLink=false, got %+v", vm)
			}
		}
	}

	// Removed llgo.cstr / llgo.funcAddr / llgo.alloca must be rejected.
	for _, bad := range []string{
		`package p; import _ "unsafe"; //go:linkname f llgo.cstr` + "\n" + `func f(s string) *byte`,
		`package p; import "unsafe"; //go:linkname f llgo.funcAddr` + "\n" + `func f(fn any) unsafe.Pointer`,
		`package p; import "unsafe"; //go:linkname f llgo.alloca` + "\n" + `func f(n uintptr) unsafe.Pointer`,
	} {
		if _, err := ParseAndCheck(Config{PkgPath: "p", GoVersion: "go1.24", Target: darwinSpec}, []SourceFile{{Name: "rm.go", Src: bad}}); err == nil {
			t.Fatalf("expected error for removed builtin: %s", bad)
		}
	}
}

func assertConstInt(t *testing.T, cp *CheckedPackage, name string, want int64) {
	t.Helper()
	obj := cp.Pkg.Scope().Lookup(name)
	if obj == nil {
		t.Fatalf("missing const %s", name)
	}
	c, ok := obj.(*types2.Const)
	if !ok {
		t.Fatalf("%s is not a constant: %T", name, obj)
	}
	got, ok := constant.Int64Val(c.Val())
	if !ok {
		t.Fatalf("const %s value %v is not int64", name, c.Val())
	}
	if got != want {
		t.Fatalf("const %s = %d, want %d", name, got, want)
	}
}

func TestLLGoLinkOnMethods(t *testing.T) {
	spec, _ := target.Resolve("darwin", "arm64", "")
	src := `package p
type Key uint32
// llgo:link Key.Get C.my_key_get
func (k Key) Get() uintptr { return 0 }
// llgo:link (*Key).Set C.my_key_set
func (k *Key) Set(v uintptr) int32 { return 0 }
//llgo:link Key.Del C.my_key_del
func (k Key) Del() int32 { return 0 }
`
	cp, err := ParseAndCheck(Config{PkgPath: "p", GoVersion: "go1.26", Target: spec}, []SourceFile{{Name: "a.go", Src: src}})
	if err != nil {
		t.Fatalf("ParseAndCheck failed: %v", err)
	}
	want := map[string]string{
		"Get": "my_key_get",
		"Set": "my_key_set",
		"Del": "my_key_del",
	}
	got := map[string]string{}
	for fn, fm := range cp.Meta.FuncByObj {
		if fm.Link != nil && fm.Link.Namespace == directive.LinkC {
			got[fn.Name()] = fm.Link.Symbol
		}
	}
	for name, sym := range want {
		if got[name] != sym {
			t.Fatalf("method %s link symbol = %q, want %q (all=%v)", name, got[name], sym, got)
		}
	}
}
