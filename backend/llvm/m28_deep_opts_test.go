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

func TestM28DeepProfileOptimizationsEndToEnd(t *testing.T) {
	helperSrc := `package helper

type View struct {
	Data []byte
	Tag  int
}

//go:noinline
func TrimView(b []byte) []byte {
	if len(b) > 2 {
		return b[1 : len(b)-1]
	}
	return b
}

//go:noinline
func WrapView(b []byte) View {
	return View{Data: TrimView(b), Tag: len(b)}
}

type MonoOp interface {
	Compute(x uint64) uint64
}

type BiOp interface {
	Mix(x uint64) uint64
}

type MonoImpl struct{ Mul uint64 }

func (m *MonoImpl) Compute(x uint64) uint64 { return x*m.Mul + 17 }

type BiA struct{ K uint64 }
type BiB struct{ K uint64 }

func (a *BiA) Mix(x uint64) uint64 { return x ^ a.K }
func (b *BiB) Mix(x uint64) uint64 { return x + b.K }
`

	mainSrc := `package main

import (
	"fmt"
	"math"
	"m28test/helper"
	"os/exec"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
)

// --- 1. Coalescing 4 MiB page allocator + noscan slice_grow ---

func testCoalescingPagesAndNoScanSliceGrow() uint64 {
	var total uint64
	sizes := []int{8192, 16384, 32768, 65536, 131072}
	for round := 0; round < 24; round++ {
		live := make([][]byte, 0, len(sizes)*2)
		for _, sz := range sizes {
			b := make([]byte, sz)
			b[0] = byte(round + sz/4096)
			b[sz-1] = byte(round*3 + 7)
			live = append(live, b)
		}
		for _, b := range live {
			total += uint64(b[0]) + uint64(b[len(b)-1])
		}
		if round%8 == 7 {
			runtime.GC()
		}
	}
	// Trigger multiple noscan slice_grow steps on []uint64.
	var nums []uint64
	for i := uint64(0); i < 4096; i++ {
		nums = append(nums, i*3+1)
	}
	for _, v := range nums {
		total += v
	}
	return total
}

// --- 2. Constant interface boxing + NoReturn panic/recover ---

//go:noinline
func boxConstString() any {
	return "const-boxed-value"
}

//go:noinline
func panicConstAndRecover() (got string) {
	defer func() {
		if r := recover(); r != nil {
			got = r.(string)
		}
	}()
	panic("m28-const-panic")
}

func testConstantBoxingAndPanic() (uint64, string) {
	// Warmup
	_ = boxConstString()
	var m1, m2 runtime.MemStats
	runtime.ReadMemStats(&m1)
	var acc uint64
	for i := 0; i < 1000; i++ {
		v := boxConstString()
		if v.(string) == "const-boxed-value" {
			acc++
		}
	}
	runtime.ReadMemStats(&m2)
	if m2.Mallocs-m1.Mallocs > 8 {
		panic(fmt.Sprintf("constant interface boxing allocated %d times", m2.Mallocs-m1.Mallocs))
	}
	return acc, panicConstAndRecover()
}

// --- 3. Specialized struct equal/hash (padding, string, float NaN/-0, blank _, iface panic) ---

type PaddedStrKey struct {
	Tag  uint8
	ID   uint64
	_    uint16
	Name string
}

type FloatStruct struct {
	Tag uint8
	Val float64
}

type IfaceOrderStruct struct {
	Box any
	Num int
}

type NamedBox struct {
	V int
}

func testSpecializedStructEqHashAndTypeAsserts() int {
	// Padded struct with string & blank field as map key.
	m := make(map[PaddedStrKey]int, 32)
	for i := 0; i < 64; i++ {
		k := PaddedStrKey{Tag: uint8(i % 7), ID: uint64(i * 11), Name: fmt.Sprintf("key-%d", i)}
		m[k] = i + 100
	}
	sum := 0
	for i := 0; i < 64; i++ {
		k := PaddedStrKey{Tag: uint8(i % 7), ID: uint64(i * 11), Name: fmt.Sprintf("key-%d", i)}
		v, ok := m[k]
		if !ok || v != i+100 {
			panic(fmt.Sprintf("map lookup mismatch for i=%d: got %d,%v", i, v, ok))
		}
		sum += v
	}
	// Verify any == any for padded string struct and float NaN / -0.0 semantics.
	var a1 any = PaddedStrKey{Tag: 3, ID: 99, Name: "abc"}
	var a2 any = PaddedStrKey{Tag: 3, ID: 99, Name: "abc"}
	var a3 any = PaddedStrKey{Tag: 3, ID: 99, Name: "abd"}
	if a1 != a2 || a1 == a3 {
		panic("padded struct any equality failed")
	}
	negZero := math.Copysign(0, -1)
	var f1 any = FloatStruct{Tag: 1, Val: 0.0}
	var f2 any = FloatStruct{Tag: 1, Val: negZero}
	var fNan any = FloatStruct{Tag: 1, Val: math.NaN()}
	if f1 != f2 {
		panic("-0.0 should equal +0.0 in FloatStruct")
	}
	if fNan == fNan {
		panic("NaN should not equal NaN in FloatStruct")
	}
	// Declaration-order uncomparable interface field MUST panic even if later scalar differs!
	panicked := false
	func() {
		defer func() {
			if recover() != nil {
				panicked = true
			}
		}()
		var i1 any = IfaceOrderStruct{Box: []int{1}, Num: 1}
		var i2 any = IfaceOrderStruct{Box: []int{1}, Num: 2}
		_ = (i1 == i2)
	}()
	if !panicked {
		panic("expected uncomparable interface field in struct to panic")
	}

	// Fast canonical pointer-to-named assertion including reflect.New compatibility!
	nb := reflect.New(reflect.TypeOf(NamedBox{})).Interface()
	if p, ok := nb.(*NamedBox); !ok || p == nil {
		panic("reflect.New(*NamedBox) failed fast canonical type assertion")
	}
	// Dynamic unnamed reflect.StructOf assertion must still work via fallback.
	st := reflect.StructOf([]reflect.StructField{
		{Name: "X", Type: reflect.TypeOf(int(0))},
		{Name: "Y", Type: reflect.TypeOf(string(""))},
	})
	sv := reflect.New(st).Elem()
	sv.Field(0).SetInt(77)
	sv.Field(1).SetString("ok")
	if got, ok := sv.Interface().(struct {
		X int
		Y string
	}); !ok || got.X != 77 || got.Y != "ok" {
		panic("reflect.StructOf type assertion failed")
	}
	return sum
}

// --- 4. Interprocedural param->return escape analysis ---

//go:noinline
func useRetAliasLocal(seed byte) int {
	buf := make([]byte, 16)
	buf[0] = seed
	buf[1] = seed + 1
	buf[2] = seed + 2
	v := helper.WrapView(buf)
	return int(v.Data[0]) + int(v.Data[1]) + v.Tag
}

//go:noinline
func useRetAliasEscape(seed byte) []byte {
	buf := make([]byte, 8)
	buf[1] = seed + 9
	return helper.TrimView(buf)
}

func testRetAliasEscape() int {
	_ = useRetAliasLocal(1)
	var m1, m2 runtime.MemStats
	runtime.ReadMemStats(&m1)
	acc := 0
	for i := 0; i < 500; i++ {
		acc += useRetAliasLocal(byte(i))
	}
	runtime.ReadMemStats(&m2)
	if m2.Mallocs-m1.Mallocs > 8 {
		panic(fmt.Sprintf("ret-alias local slice escaped: %d allocs", m2.Mallocs-m1.Mallocs))
	}
	esc := useRetAliasEscape(5)
	if len(esc) != 6 || esc[0] != 14 {
		panic(fmt.Sprintf("ret-alias escaped slice corrupted: len=%d first=%d", len(esc), esc[0]))
	}
	return acc + int(esc[0])
}

// --- 5. Guarded ThinLTO Whole-Program Devirtualization (mono & bimorphic) ---

//go:noinline
func runMono(op helper.MonoOp, n int) uint64 {
	var s uint64
	for i := 0; i < n; i++ {
		s += op.Compute(uint64(i))
	}
	return s
}

//go:noinline
func runBi(ops []helper.BiOp, n int) uint64 {
	var s uint64
	for i := 0; i < n; i++ {
		s += ops[i&1].Mix(uint64(i))
	}
	return s
}

// --- 6. Fork safety under active concurrent GC ---

func testForkSafetyUnderGC() string {
	var stop atomic.Bool
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				_ = make([]byte, 4096)
			}
		}()
	}
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.Command("cmd", "/c", "echo", "fork-gc-ok")
	} else {
		cmd = exec.Command("/bin/echo", "fork-gc-ok")
	}
	out, err := cmd.Output()
	stop.Store(true)
	wg.Wait()
	if err != nil {
		panic(fmt.Sprintf("fork under GC failed: %v", err))
	}
	return strings.TrimSpace(string(out))
}

func main() {
	c1 := testCoalescingPagesAndNoScanSliceGrow()
	c2, pmsg := testConstantBoxingAndPanic()
	c3 := testSpecializedStructEqHashAndTypeAsserts()
	c4 := testRetAliasEscape()
	c5 := runMono(&helper.MonoImpl{Mul: 3}, 1000) + runBi([]helper.BiOp{&helper.BiA{K: 13}, &helper.BiB{K: 29}}, 1000)
	fmsg := testForkSafetyUnderGC()
	fmt.Printf("m28-ok p=%d b=%d/%s eq=%d ra=%d wpd=%d fork=%s", c1, c2, pmsg, c3, c4, c5, fmsg)
}
`

	modDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module m28test\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(modDir, "helper"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modDir, "helper", "helper.go"), []byte(helperSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(mainSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	cacheDir := sharedTestCacheDir(t)

	for _, mode := range []struct {
		name string
		opt  backend.OptLevel
		lto  bool
	}{
		{"O2", backend.OptO2, false},
		{"O3-lto", backend.OptO3, true},
	} {
		t.Run(mode.name, func(t *testing.T) {
			be, err := llvm.New(spec, mode.opt, true)
			if err != nil {
				t.Fatalf("llvm.New: %v", err)
			}
			defer be.Close()
			bin := filepath.Join(t.TempDir(), "m28_app")
			_, err = driver.BuildModule(driver.BuildModuleRequest{
				ModuleDir:  modDir,
				EntryPkg:   ".",
				GOROOT:     runtime.GOROOT(),
				Target:     spec,
				Backend:    be,
				Opts:       backend.Options{OptLevel: mode.opt, EmitObject: true, EnableLTO: mode.lto},
				CacheDir:   cacheDir,
				RuntimeC:   filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c"),
				OutputPath: bin,
			})
			if err != nil {
				t.Fatalf("BuildModule(%s) failed: %v", mode.name, err)
			}
			out, err := exec.Command(bin).CombinedOutput()
			if err != nil {
				t.Fatalf("run(%s) failed: %v\n%s", mode.name, err, string(out))
			}
			got := strings.TrimSpace(string(out))
			if !strings.HasPrefix(got, "m28-ok ") || !strings.Contains(got, "b=1000/m28-const-panic") || !strings.Contains(got, "fork=fork-gc-ok") {
				t.Fatalf("unexpected output (%s): %q", mode.name, got)
			}
			t.Logf("M28(%s) PASSED: %s", mode.name, got)
		})
	}
}

func TestM28ProfileGuidedOptimizationEndToEnd(t *testing.T) {
	profdataBin, err := exec.LookPath("llvm-profdata")
	if err != nil {
		if _, serr := os.Stat("/opt/homebrew/opt/llvm@22/bin/llvm-profdata"); serr == nil {
			profdataBin = "/opt/homebrew/opt/llvm@22/bin/llvm-profdata"
		} else {
			t.Skip("llvm-profdata not available")
		}
	}

	src := `package main

import "fmt"

//go:noinline
func hotDispatch(n int) uint64 {
	var acc uint64 = 1
	for i := 0; i < n; i++ {
		switch i & 3 {
		case 0:
			acc = acc*3 + uint64(i)
		case 1:
			acc ^= uint64(i) << 3
		case 2:
			acc += uint64(i) * 7
		default:
			acc = (acc >> 1) + uint64(i)
		}
	}
	return acc
}

func main() {
	fmt.Printf("pgo-ok %d\n", hotDispatch(200000))
}
`
	modDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module m28pgo\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	cacheDir := sharedTestCacheDir(t)
	rawDir := filepath.Join(t.TempDir(), "profraw")
	if err := os.MkdirAll(rawDir, 0o755); err != nil {
		t.Fatal(err)
	}

	be, err := llvm.New(spec, backend.OptO3, true)
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()

	// 1. Build PGO-instrumented binary (-pgo-gen)
	genBin := filepath.Join(t.TempDir(), "app_pgogen")
	_, err = driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  modDir,
		EntryPkg:   ".",
		GOROOT:     runtime.GOROOT(),
		Target:     spec,
		Backend:    be,
		Opts:       backend.Options{OptLevel: backend.OptO3, EmitObject: true, EnableLTO: true, PGOGenDir: rawDir},
		CacheDir:   cacheDir,
		RuntimeC:   filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c"),
		OutputPath: genBin,
	})
	if err != nil {
		t.Fatalf("PGO gen BuildModule failed: %v", err)
	}
	outGen, err := exec.Command(genBin).CombinedOutput()
	if err != nil {
		t.Fatalf("run app_pgogen failed: %v\n%s", err, string(outGen))
	}

	rawFiles, err := filepath.Glob(filepath.Join(rawDir, "*.profraw"))
	if err != nil || len(rawFiles) == 0 {
		t.Fatalf("expected .profraw files in %s, got %v (err=%v)", rawDir, rawFiles, err)
	}

	// 2. Merge raw profiles with llvm-profdata
	profData := filepath.Join(t.TempDir(), "merged.profdata")
	mergeArgs := append([]string{"merge", "-o", profData}, rawFiles...)
	if mout, err := exec.Command(profdataBin, mergeArgs...).CombinedOutput(); err != nil {
		t.Fatalf("llvm-profdata merge failed: %v\n%s", err, string(mout))
	}

	// 3. Rebuild with -pgo=<merged.profdata> + -O3 -lto
	useBin := filepath.Join(t.TempDir(), "app_pgouse")
	_, err = driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  modDir,
		EntryPkg:   ".",
		GOROOT:     runtime.GOROOT(),
		Target:     spec,
		Backend:    be,
		Opts:       backend.Options{OptLevel: backend.OptO3, EmitObject: true, EnableLTO: true, PGOProfile: profData},
		CacheDir:   cacheDir,
		RuntimeC:   filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c"),
		OutputPath: useBin,
	})
	if err != nil {
		t.Fatalf("PGO use BuildModule failed: %v", err)
	}
	outUse, err := exec.Command(useBin).CombinedOutput()
	if err != nil {
		t.Fatalf("run app_pgouse failed: %v\n%s", err, string(outUse))
	}
	if strings.TrimSpace(string(outGen)) != strings.TrimSpace(string(outUse)) || !strings.HasPrefix(string(outUse), "pgo-ok ") {
		t.Fatalf("PGO output mismatch: gen=%q use=%q", string(outGen), string(outUse))
	}
	t.Logf("M28 PGO E2E PASSED (raw=%d): %s", len(rawFiles), strings.TrimSpace(string(outUse)))
}
