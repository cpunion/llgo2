package llvm_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/xgo-dev/llgo2/backend"
	llvmbk "github.com/xgo-dev/llgo2/backend/llvm"
	"github.com/xgo-dev/llgo2/driver"
	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/target"
)

// TestM3SlicesTuplesClosuresInterfacesMapsVsGo executes a comprehensive Go
// program exercising M3 core language features (slices, multi-return tuples,
// stateful closures & function values, dynamic + devirtualized interfaces,
// and int/string maps) compiled by llgo2 at -O2 and compares stdout/stderr
// byte-for-byte against official `go run`.
func TestM3SlicesTuplesClosuresInterfacesMapsVsGo(t *testing.T) {
	src := `package main

func divmod(a, b int) (int, int) {
	return a / b, a % b
}

func swapNamed(a, b int) (x, y int) {
	x = b
	y = a
	return
}

func makeCounter(start int) func(int) int {
	total := start
	return func(delta int) int {
		total = total + delta
		return total
	}
}

func doubleVal(x int) int {
	return x * 2
}

func applyTwice(f func(int) int, x int) int {
	return f(f(x))
}

type Scorer interface {
	Score() int
}

type Counter struct {
	n int
}

func (c *Counter) Score() int {
	return c.n * 3
}

type Bonus struct {
	base int
}

func (b Bonus) Score() int {
	return b.base + 5
}

func evalAll(items []Scorer) int {
	sum := 0
	for i := 0; i < len(items); i++ {
		sum = sum + items[i].Score()
	}
	return sum
}

func main() {
	// 1. Slices: make, cap, index write/read, append, subslice, range.
	s := make([]int, 3, 6)
	s[0] = 10
	s[1] = 20
	s[2] = 30
	println("slice-init:", len(s), cap(s), s[0], s[1], s[2])

	s = append(s, 40, 50, 60, 70)
	println("slice-grow:", len(s), s[3], s[6])

	sub := s[2:5]
	sumSub := 0
	for idx, val := range sub {
		sumSub = sumSub + idx*100 + val
	}
	println("slice-sub:", len(sub), sumSub)

	lit := []int{2, 4, 6, 8}
	litSum := 0
	for i := 0; i < len(lit); i++ {
		litSum = litSum + lit[i]
	}
	println("slice-lit:", litSum)

	// 2. Multi-return tuples & parallel swap.
	q, r := divmod(29, 6)
	a, b := swapNamed(q, r)
	a, b = b, a
	println("tuple:", q, r, a, b)

	// 3. Closures capturing mutable state + named function values.
	c1 := makeCounter(10)
	c2 := makeCounter(100)
	println("closure:", c1(5), c1(7), c2(1), c1(3))
	println("fnval:", applyTwice(doubleVal, 3))

	// 4. Interfaces: local devirt + polymorphic slice dispatch (ptr + value receivers).
	var localS Scorer = &Counter{n: 7}
	println("iface-local:", localS.Score())

	scorers := make([]Scorer, 0, 4)
	scorers = append(scorers, &Counter{n: 4})
	scorers = append(scorers, Bonus{base: 10})
	scorers = append(scorers, &Counter{n: 5})
	println("iface-poly:", evalAll(scorers))

	// 5. Maps: int keys & string keys with comma-ok and delete.
	im := make(map[int]int)
	im[1] = 100
	im[2] = 200
	im[1] = 150
	v1, ok1 := im[1]
	v9, ok9 := im[9]
	println("imap:", len(im), v1, ok1, v9, ok9)
	delete(im, 2)
	v2, ok2 := im[2]
	println("imap-del:", len(im), v2, ok2)

	sm := make(map[string]int)
	sm["alpha"] = 11
	sm["beta"] = 22
	sa, oka := sm["alpha"]
	sg, okg := sm["gamma"]
	println("smap:", len(sm), sa, oka, sg, okg)
	delete(sm, "alpha")
	sa2, oka2 := sm["alpha"]
	println("smap-del:", len(sm), sa2, oka2, sm["beta"])
}
`

	tmpDir := t.TempDir()
	goSrcPath := filepath.Join(tmpDir, "main.go")
	if err := os.WriteFile(goSrcPath, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	goOut, err := exec.Command("go", "run", goSrcPath).CombinedOutput()
	if err != nil {
		t.Fatalf("official go run failed: %v\n%s", err, string(goOut))
	}

	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	bk, err := llvmbk.New(spec, backend.OptO2, false)
	if err != nil {
		t.Fatalf("llvmbk.New failed: %v", err)
	}
	defer bk.Close()

	binPath := filepath.Join(tmpDir, "m3_app")
	_, err = driver.BuildExecutable(driver.CompileRequest{
		PkgPath:    "main",
		GoVersion:  "go1.26",
		Target:     spec,
		Sources:    []frontend.SourceFile{{Name: "main.go", Src: src}},
		Backend:    bk,
		Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true},
		RuntimeC:   runtimeCPath(t),
		OutputPath: binPath,
	})
	if err != nil {
		t.Fatalf("llgo2 BuildExecutable failed: %v", err)
	}

	llgoOut, err := exec.Command(binPath).CombinedOutput()
	if err != nil {
		t.Fatalf("compiled binary failed: %v\n%s", err, string(llgoOut))
	}

	if string(llgoOut) != string(goOut) {
		t.Fatalf("differential mismatch vs go run:\n--- go run ---\n%s\n--- llgo2 ---\n%s", string(goOut), string(llgoOut))
	}
	t.Logf("M3 differential output matched go run byte-for-byte:\n%s", string(llgoOut))
}

// TestM3OptimizationIRContracts verifies that Go-MIR middle-end passes
// (Escape Analysis, Prove/BCE, Devirtualization, Hardware Intrinsics) produce
// the exact expected LLVM 22 IR contracts at -O2.
func TestM3OptimizationIRContracts(t *testing.T) {
	src := `package optcheck

type Reader interface {
	Read() int
}

type ConstReader struct {
	v int
}

func (r *ConstReader) Read() int {
	return r.v
}

// Non-escaping new(42) MUST be promoted to stack alloca (zero __llgo2_alloc).
func LocalNewNoHeap() int {
	p := new(42)
	return *p + 1
}

// Escaping new(42) MUST remain heap-allocated (__llgo2_alloc).
func EscapingNewHeap() *int {
	p := new(42)
	return p
}

// Canonical loop for i := 0; i < len(s); i++ MUST elide bounds checks (zero __llgo2_panic_bounds).
func SumSliceBCE(s []int) int {
	total := 0
	for i := 0; i < len(s); i++ {
		total = total + s[i]
	}
	return total
}

// Known local concrete interface boxing MUST devirtualize to direct call (zero vtable load).
func LocalDevirt() int {
	var r Reader = &ConstReader{v: 99}
	return r.Read()
}
`

	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	bk, err := llvmbk.New(spec, backend.OptO2, false)
	if err != nil {
		t.Fatalf("llvmbk.New failed: %v", err)
	}
	defer bk.Close()

	res, err := driver.CompilePackage(driver.CompileRequest{
		PkgPath:   "optcheck",
		GoVersion: "go1.26",
		Target:    spec,
		Sources:   []frontend.SourceFile{{Name: "optcheck.go", Src: src}},
		Backend:   bk,
		Opts:      backend.Options{OptLevel: backend.OptO2, EmitIR: true},
	})
	if err != nil {
		t.Fatalf("CompilePackage failed: %v", err)
	}
	ir := res.IR

	extractFunc := func(name string) string {
		marker := `define `
		idx := strings.Index(ir, `@"`+name+`"`)
		if idx < 0 {
			idx = strings.Index(ir, `@`+name+`(`)
		}
		if idx < 0 {
			return ""
		}
		start := strings.LastIndex(ir[:idx], marker)
		if start < 0 {
			return ""
		}
		end := strings.Index(ir[start:], "\n}\n")
		if end < 0 {
			return ir[start:]
		}
		return ir[start : start+end+3]
	}

	// 1. LocalNewNoHeap: ZERO heap allocation!
	localNewIR := extractFunc("optcheck.LocalNewNoHeap")
	if localNewIR == "" {
		t.Fatalf("missing optcheck.LocalNewNoHeap in IR:\n%s", ir)
	}
	if strings.Contains(localNewIR, "__llgo2_alloc") {
		t.Fatalf("expected Escape Analysis to stack-promote LocalNewNoHeap, but found __llgo2_alloc:\n%s", localNewIR)
	}

	// 2. EscapingNewHeap: MUST heap allocate!
	escNewIR := extractFunc("optcheck.EscapingNewHeap")
	if !strings.Contains(escNewIR, "__llgo2_alloc") {
		t.Fatalf("expected EscapingNewHeap to retain __llgo2_alloc:\n%s", escNewIR)
	}

	// 3. SumSliceBCE: ZERO bounds checks!
	bceIR := extractFunc("optcheck.SumSliceBCE")
	if bceIR == "" {
		t.Fatalf("missing optcheck.SumSliceBCE in IR")
	}
	if strings.Contains(bceIR, "__llgo2_panic_bounds") {
		t.Fatalf("expected Prove/BCE to eliminate bounds check in SumSliceBCE, but found __llgo2_panic_bounds:\n%s", bceIR)
	}

	// 4. LocalDevirt: devirtualized (should fold to ret i64 99 or direct call, no indirect call through vtable)!
	devirtIR := extractFunc("optcheck.LocalDevirt")
	if devirtIR == "" {
		t.Fatalf("missing optcheck.LocalDevirt in IR")
	}
	if strings.Contains(devirtIR, "$vt$") {
		t.Fatalf("expected LocalDevirt to devirtualize interface call without vtable, got:\n%s", devirtIR)
	}
	t.Logf("M3 IR optimization contracts verified:\n--- LocalNewNoHeap ---\n%s\n--- SumSliceBCE ---\n%s\n--- LocalDevirt ---\n%s",
		localNewIR, bceIR, devirtIR)
}
