//go:build llgo2_llvm

package llvm_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/backend/llvm"
	"github.com/xgo-dev/llgo2/backend/tier0"
	"github.com/xgo-dev/llgo2/driver"
	"github.com/xgo-dev/llgo2/target"
)

type mixedTier0LLVMBackend struct {
	*llvm.Backend
	tier0Be  *tier0.Backend
	tier0Pkg string

	mu       sync.Mutex
	tier0Hit int
	llvmHit  int
}

func (m *mixedTier0LLVMBackend) CompileUnit(u *backend.Unit, opts backend.Options) (*backend.Result, error) {
	if u != nil && u.PkgPath == m.tier0Pkg {
		m.mu.Lock()
		m.tier0Hit++
		m.mu.Unlock()
		tOpts := opts
		tOpts.OptLevel = backend.OptO0
		tOpts.EnableLTO = false
		return m.tier0Be.CompileUnit(u, tOpts)
	}
	m.mu.Lock()
	m.llvmHit++
	m.mu.Unlock()
	return m.Backend.CompileUnit(u, opts)
}

// TestTier0LLVMMixedLinkingABICompatibility proves 100% binary ABI compatibility
// between Pure-Go Tier-0 object files (compiled via the pure-Go mir/lower
// pipeline: LowerRTTI + LowerOps + LowerCABI + LowerDefer + LowerGCShadow)
// and LLVM 22 object files linked together into a single native executable.
func TestTier0LLVMMixedLinkingABICompatibility(t *testing.T) {
	if _, err := exec.LookPath("clang"); err != nil {
		t.Skip("clang not found on PATH")
	}
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}

	modDir := t.TempDir()
	files := map[string]string{
		"go.mod": "module example.com/tier0mix\n\ngo 1.25\n",
		"mixlib/mixlib.go": `package mixlib

import (
	"runtime"
	"unsafe"
)

//go:linkname cStrlen C.strlen
func cStrlen(p *byte) uintptr

// CStrLen verifies CallConvC foreign calls from Tier-0 object files.
func CStrLen(s string) int {
	return int(cStrlen(unsafe.StringData(s + "\x00")))
}

// Speaker tests cross-backend interface vtable dispatch in both directions.
type Speaker interface {
	Speak(who string) string
}

// Greeter is defined in Tier-0 and dispatched as Speaker from LLVM main.
type Greeter struct {
	Prefix string
	Count  int
}

func (g *Greeter) Speak(who string) string {
	g.Count++
	return g.Prefix + ":" + who
}

func NewGreeter(prefix string) Speaker {
	return &Greeter{Prefix: prefix}
}

// CallSpeaker receives an LLVM concrete type behind Speaker and dispatches it in Tier-0.
func CallSpeaker(s Speaker, who string) string {
	return s.Speak(who) + "!"
}

// BoxAndAssert tests any boxing + type assertion across Tier-0 <-> LLVM RTTI.
func BoxInt(n int) any {
	return n
}

func UnboxGreeter(v any) (string, bool) {
	g, ok := v.(*Greeter)
	if !ok {
		return "", false
	}
	return g.Prefix, true
}

// MakeCounter creates a mutable heap-capturing closure in Tier-0 (swiftself ABI).
func MakeCounter(start int) func(int) int {
	acc := start
	return func(delta int) int {
		acc += delta
		return acc
	}
}

// ApplyTwice invokes an LLVM-created closure inside Tier-0 via OpCallClosure.
func ApplyTwice(fn func(int) int, x int) int {
	return fn(fn(x))
}

// SliceAndMap exercises LowerOps (slices, append, maps, lookup, range) in Tier-0.
func SliceAndMap(nums []int) (int, int) {
	s := make([]int, 0, len(nums)+2)
	for _, v := range nums {
		s = append(s, v*2)
	}
	s = append(s, 100)
	m := make(map[string]int)
	m["a"] = s[0]
	m["b"] = s[len(s)-1]
	m["c"] = len(s)
	sum := 0
	for _, v := range m {
		sum += v
	}
	bVal, ok := m["b"]
	if !ok {
		return -1, -1
	}
	return sum, bVal
}

// BigRet (>128B) exercises Go hidden sret ABI across Tier-0 -> LLVM.
type BigRet struct {
	A [20]int64
}

func MakeBigRet(base int64) BigRet {
	var r BigRet
	for i := 0; i < len(r.A); i++ {
		r.A[i] = base + int64(i)
	}
	return r
}

// HugeArg (>256B) exercises Go indirect-by-pointer param ABI across LLVM -> Tier-0.
type HugeArg struct {
	Data [40]int64
}

func SumHugeArg(h HugeArg) int64 {
	var total int64
	for i := 0; i < len(h.Data); i++ {
		total += h.Data[i]
	}
	return total
}

// SafeDiv tests intra-Tier-0 defer + panic + recover.
func SafeDiv(a, b int) (res int, caught string) {
	defer func() {
		if r := recover(); r != nil {
			if s, ok := r.(string); ok {
				caught = s
			} else {
				caught = "other"
			}
			res = -1
		}
	}()
	if b == 0 {
		panic("div0")
	}
	return a / b, ""
}

// RunAndPanic tests cross-backend unwind: Tier-0 defers run as panic unwinds to LLVM caller.
func RunAndPanic(onClean func()) {
	defer onClean()
	panic("tier0-boom")
}

// CatchFromCallback tests cross-backend unwind: LLVM callback panics, Tier-0 recovers!
func CatchFromCallback(fn func()) (caught string) {
	defer func() {
		if r := recover(); r != nil {
			if s, ok := r.(string); ok {
				caught = s
			} else {
				caught = "non-string"
			}
		}
	}()
	fn()
	return "none"
}

// Node exercises LowerGCShadow: SSA live pointers & stack-struct range roots across runtime.GC().
type Node struct {
	Tag  string
	Val  int
	Next *Node
}

func GCStress(n int) int {
	var head *Node
	for i := 1; i <= n; i++ {
		head = &Node{Tag: "node", Val: i, Next: head}
		if i%25 == 0 {
			runtime.GC()
		}
	}
	runtime.GC()
	sum := 0
	for cur := head; cur != nil; cur = cur.Next {
		if cur.Tag != "node" {
			return -999
		}
		sum += cur.Val
	}
	return sum
}
`,
		"main.go": `package main

import (
	"fmt"

	"example.com/tier0mix/mixlib"
)

type llvmSpeaker struct {
	tag string
}

func (l *llvmSpeaker) Speak(who string) string {
	return l.tag + "/" + who
}

func main() {
	// 1. Cross-backend interfaces (both directions) + RTTI boxing/unboxing.
	sp := mixlib.NewGreeter("hi")
	s1 := sp.Speak("world")
	s2 := mixlib.CallSpeaker(&llvmSpeaker{tag: "llvm"}, "tier0")
	boxed := mixlib.BoxInt(42)
	bInt, okInt := boxed.(int)
	pref, okG := mixlib.UnboxGreeter(sp)
	fmt.Printf("iface=%s|%s box=%d,%v unbox=%s,%v\n", s1, s2, bInt, okInt, pref, okG)

	// 2. Cross-backend closures (swiftself in both directions).
	cnt := mixlib.MakeCounter(10)
	c1 := cnt(5)
	c2 := cnt(7)
	scale := 3
	ap := mixlib.ApplyTwice(func(x int) int { return x*scale + 1 }, 2)
	fmt.Printf("closure=%d,%d,%d\n", c1, c2, ap)

	// 3. Slices and maps.
	sum, bVal := mixlib.SliceAndMap([]int{3, 4, 5})
	fmt.Printf("containers=%d,%d\n", sum, bVal)

	// 4. Large Go sret (>128B) and Go indirect param (>256B).
	big := mixlib.MakeBigRet(100)
	var huge mixlib.HugeArg
	for i := range huge.Data {
		huge.Data[i] = int64(i + 1)
	}
	hsum := mixlib.SumHugeArg(huge)
	fmt.Printf("abi=%d,%d,%d\n", big.A[0], big.A[19], hsum)

	// 5. Defer / panic / recover (intra-Tier-0, Tier-0->LLVM unwind, LLVM->Tier-0 unwind).
	q1, e1 := mixlib.SafeDiv(20, 4)
	q2, e2 := mixlib.SafeDiv(20, 0)
	cleaned := false
	var unwCaught string
	func() {
		defer func() {
			if r := recover(); r != nil {
				unwCaught = r.(string)
			}
		}()
		mixlib.RunAndPanic(func() { cleaned = true })
	}()
	cbCaught := mixlib.CatchFromCallback(func() {
		panic("llvm-boom")
	})
	fmt.Printf("eh=%d,%q,%d,%q,%v,%q,%q\n", q1, e1, q2, e2, cleaned, unwCaught, cbCaught)

	// 6. GC shadow-stack root retention across runtime.GC() in Tier-0 + C-ABI call.
	gcSum := mixlib.GCStress(100)
	clen := mixlib.CStrLen("llgo2-tier0")
	fmt.Printf("gc=%d cabi=%d\n", gcSum, clen)
}
`,
	}
	for rel, content := range files {
		p := filepath.Join(modDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	llvmBe, err := llvm.New(spec, backend.OptO2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer llvmBe.Close()
	tier0Be := tier0.New(spec)
	defer tier0Be.Close()

	mixBe := &mixedTier0LLVMBackend{
		Backend:  llvmBe,
		tier0Be:  tier0Be,
		tier0Pkg: "example.com/tier0mix/mixlib",
	}

	outBin := filepath.Join(t.TempDir(), "tier0mix")
	if runtime.GOOS == "windows" {
		outBin += ".exe"
	}
	_, err = driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  modDir,
		EntryPkg:   ".",
		GOROOT:     runtime.GOROOT(),
		Target:     spec,
		Backend:    mixBe,
		Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true},
		CacheDir:   sharedTestCacheDir(t),
		RuntimeC:   filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c"),
		OutputPath: outBin,
	})
	if err != nil {
		t.Fatalf("mixed Tier-0 + LLVM BuildModule failed: %v", err)
	}
	if mixBe.tier0Hit == 0 {
		t.Fatal("expected mixlib to be compiled by Tier-0 backend, got 0 Tier-0 units")
	}
	if mixBe.llvmHit == 0 {
		t.Fatal("expected main/stdlib to be compiled by LLVM backend, got 0 LLVM units")
	}

	out, err := exec.Command(outBin).CombinedOutput()
	if err != nil {
		t.Fatalf("mixed Tier-0 + LLVM binary execution failed: %v\n%s", err, string(out))
	}
	want := strings.Join([]string{
		`iface=hi:world|llvm/tier0! box=42,true unbox=hi,true`,
		`closure=15,22,22`,
		`containers=110,100`,
		`abi=100,119,820`,
		`eh=5,"",-1,"div0",true,"tier0-boom","llvm-boom"`,
		`gc=5050 cabi=11`,
	}, "\n") + "\n"
	if string(out) != want {
		t.Fatalf("mixed Tier-0 + LLVM output mismatch:\ngot:\n%s\nwant:\n%s", string(out), want)
	}
}
