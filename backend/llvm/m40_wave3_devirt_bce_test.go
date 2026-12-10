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

// TestM40Wave3RTADevirtAndBCE verifies Wave 3 optimizations end-to-end at both
// -O0 and -O3 with LLVM GC IR verification:
//   1. Whole-program closed-world monomorphic RTA devirtualization across packages.
//   2. Exact nil-interface panic preservation on devirtualized interface calls.
//   3. Typed-nil pointer receiver preservation (`var c *Counter = nil`).
//   4. Dynamic `any -> Iface` assertion soundness when multiple concrete types
//      implement an interface reached only through dynamic type assertions.
//   5. Expanded BCE patterns (countdown loops, unsigned indices, `_ = b[7]` hints,
//      `s[i-1]`, `s[:i]`) AND soundness checks that out-of-bounds panics still
//      fire on sibling-branch mutations and wide uint64 wraparound.
func TestM40Wave3RTADevirtAndBCE(t *testing.T) {
	t.Setenv("LLGO2_VERIFY_GC_IR", "1")
	modDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module example.com/m40wave3\n\ngo 1.26\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(modDir, "worker"), 0o755); err != nil {
		t.Fatal(err)
	}

	const workerSrc = `package worker

// MonoAdder has only ONE reachable implementation (*Counter) across the whole program.
type MonoAdder interface {
	Add(delta int) int
}

type Counter struct {
	Base int
}

func (c *Counter) Add(delta int) int {
	if c == nil {
		return -delta
	}
	c.Base += delta
	return c.Base
}

//go:noinline
func CallMono(a MonoAdder, d int) int {
	return a.Add(d)
}

// DynTarget is reached ONLY via dynamic any -> DynTarget assertion with TWO
// concrete implementations so closed-world RTA must NOT devirtualize it to one.
type DynTarget interface {
	Tag() int
}

type BoxA struct{ V int }
func (a *BoxA) Tag() int { return a.V + 100 }

type BoxB struct{ V int }
func (b *BoxB) Tag() int { return b.V + 200 }

//go:noinline
func CallDynFromAny(x any) int {
	d, ok := x.(DynTarget)
	if !ok {
		return -1
	}
	return d.Tag()
}
`
	const mainSrc = `package main

import (
	"fmt"

	"example.com/m40wave3/worker"
)

//go:noinline
func sumCountdown(s []int) int {
	total := 0
	for i := len(s) - 1; i >= 0; i-- {
		total += s[i] * (i + 1)
	}
	return total
}

//go:noinline
func sumUnsigned(s []int) int {
	total := 0
	for u := uint(0); u < uint(len(s)); u++ {
		total += s[u]
	}
	return total
}

//go:noinline
func readLE64Hint(b []byte) uint64 {
	_ = b[7]
	return uint64(b[0]) | uint64(b[1])<<8 | uint64(b[2])<<16 | uint64(b[3])<<24 |
		uint64(b[4])<<32 | uint64(b[5])<<40 | uint64(b[6])<<48 | uint64(b[7])<<56
}

//go:noinline
func prevAndPrefixSum(s []int, i int) int {
	if i < 1 {
		return -1
	}
	if i >= len(s) {
		return -2
	}
	p := s[:i]
	return s[i-1] + len(p) + p[i-1]
}

//go:noinline
func siblingMutOOB(s []int, cond bool) int {
	i := 0
	if i < len(s) {
		if cond {
			i += 10
		}
		return s[i]
	}
	return -1
}

//go:noinline
func wideUintWrapOOB(s []int, u uint64) int {
	if u+1 < uint64(len(s)) {
		return s[u]
	}
	return -1
}

func mustPanic(name string, fn func()) {
	panicked := false
	func() {
		defer func() {
			if recover() != nil {
				panicked = true
			}
		}()
		fn()
	}()
	if !panicked {
		panic("expected panic in " + name)
	}
}

func main() {
	// 1. Cross-pkg monomorphic RTA devirt.
	c := &worker.Counter{Base: 10}
	r1 := worker.CallMono(c, 5)
	r2 := worker.CallMono(c, 7)
	if r1 != 15 || r2 != 22 {
		panic(fmt.Sprintf("mono devirt mismatch: %d %d", r1, r2))
	}

	// 2. Typed-nil pointer receiver preservation.
	var nilCounter *worker.Counter
	if got := worker.CallMono(nilCounter, 9); got != -9 {
		panic(fmt.Sprintf("typed-nil receiver mismatch: %d", got))
	}

	// 3. Nil-interface panic preservation.
	mustPanic("nil-interface", func() {
		var nilAdder worker.MonoAdder
		_ = worker.CallMono(nilAdder, 1)
	})

	// 4. Dynamic any -> DynTarget soundness with two concrete types.
	var a any = &worker.BoxA{V: 7}
	var b any = &worker.BoxB{V: 9}
	if ga, gb := worker.CallDynFromAny(a), worker.CallDynFromAny(b); ga != 107 || gb != 209 {
		panic(fmt.Sprintf("dyn any->iface mismatch: %d %d", ga, gb))
	}

	// 5. BCE runtime correctness + soundness checks.
	xs := []int{2, 4, 6, 8}
	if got := sumCountdown(xs); got != 2*1+4*2+6*3+8*4 {
		panic(fmt.Sprintf("countdown mismatch: %d", got))
	}
	if got := sumUnsigned(xs); got != 20 {
		panic(fmt.Sprintf("unsigned mismatch: %d", got))
	}
	raw := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	if got := readLE64Hint(raw); got != 0x0807060504030201 {
		panic(fmt.Sprintf("hint mismatch: %x", got))
	}
	if got := prevAndPrefixSum(xs, 3); got != 6+3+6 {
		panic(fmt.Sprintf("prevAndPrefix mismatch: %d", got))
	}
	if got := siblingMutOOB(xs, false); got != 2 {
		panic(fmt.Sprintf("siblingMut false mismatch: %d", got))
	}
	mustPanic("sibling-mut-oob", func() {
		_ = siblingMutOOB(xs, true)
	})
	mustPanic("wide-uint64-wrap-oob", func() {
		_ = wideUintWrapOOB(xs, ^uint64(0))
	})

	fmt.Println("M40_WAVE3_OK")
}
`
	if err := os.WriteFile(filepath.Join(modDir, "worker", "worker.go"), []byte(workerSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(mainSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		opt  backend.OptLevel
	}{
		{"O0", backend.OptO0},
		{"O3", backend.OptO3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			be, err := llvm.New(spec, tc.opt, false)
			if err != nil {
				t.Fatal(err)
			}
			defer be.Close()
			outBin := filepath.Join(t.TempDir(), "m40wave3_"+tc.name)
			if runtime.GOOS == "windows" {
				outBin += ".exe"
			}
			_, err = driver.BuildModule(driver.BuildModuleRequest{
				ModuleDir:  modDir,
				EntryPkg:   ".",
				GOROOT:     runtime.GOROOT(),
				Target:     spec,
				Backend:    be,
				CacheDir:   sharedTestCacheDir(t),
				RuntimeC:   filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c"),
				OutputPath: outBin,
				Opts: backend.Options{
					OptLevel:   tc.opt,
					EmitObject: true,
				},
			})
			if err != nil {
				t.Fatalf("BuildModule(%s): %v", tc.name, err)
			}
			out, err := exec.Command(outBin).CombinedOutput()
			if err != nil {
				t.Fatalf("run(%s) failed: %v\n%s", tc.name, err, string(out))
			}
			if !strings.Contains(string(out), "M40_WAVE3_OK") {
				t.Fatalf("run(%s) unexpected output:\n%s", tc.name, string(out))
			}
		})
	}
}
