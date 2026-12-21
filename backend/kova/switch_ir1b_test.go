package kova_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/backend/kova"
	"github.com/xgo-dev/llgo2/driver"
	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/target"
)

const switchIR1BParitySrc = `package main

const (
	minInt64 int64 = -1 << 63
	maxInt64 int64 = 1<<63 - 1
)

var logSum int

func side(tag int, val int) int {
	logSum = logSum*10 + tag
	return val
}

//go:noinline
func swSideEffectOrder(x int) int {
	switch x {
	case side(1, 10), side(2, 20):
		return 100
	case side(3, 30):
		return 200
	default:
		return 300
	}
}

//go:noinline
func swFallthroughConst(x int) int {
	res := 0
	switch x {
	case -2, -1:
		res += 1
		fallthrough
	case 0:
		res += 2
		fallthrough
	case 1, 2:
		res += 4
	default:
		res = 99
	}
	return res
}

//go:noinline
func swFallthroughSideEffect(x int) int {
	res := 0
	switch x {
	case side(4, 1):
		res += 10
		fallthrough
	case side(5, 2):
		res += 20
	default:
		res = 30
	}
	return res
}

//go:noinline
func swWideI64(x int64) int {
	switch x {
	case minInt64:
		return 1
	case -1 << 50:
		return 2
	case -1:
		return 3
	case 0, 1:
		return 4
	case 1 << 50:
		return 5
	case maxInt64:
		return 6
	default:
		return 7
	}
}

//go:noinline
func swWideU64(x uint64) int {
	switch x {
	case 0:
		return 10
	case 1 << 63:
		return 20
	case ^uint64(0):
		return 30
	default:
		return 40
	}
}

//go:noinline
func swI8(x int8) int {
	switch x {
	case -128:
		return 1
	case -1:
		return 2
	case 0:
		return 3
	case 127:
		return 4
	default:
		return 5
	}
}

//go:noinline
func swU8(x uint8) int {
	switch x {
	case 0:
		return 11
	case 127:
		return 22
	case 128:
		return 33
	case 255:
		return 44
	default:
		return 55
	}
}

//go:noinline
func swType(x any) int {
	switch v := x.(type) {
	case int:
		return v + 1
	case string:
		return len(v) + 10
	case bool:
		if v {
			return 100
		}
		return 101
	default:
		return -1
	}
}

//go:noinline
func swMultiKeyPhi(x int, a int, b int) int {
	v := a
	switch x {
	case 1, 2, 3:
		v = b + 7
	case 4, 5:
		v = a + b
	}
	return v
}

func main() {
	logSum = 0
	r1 := swSideEffectOrder(20)
	l1 := logSum
	logSum = 0
	r2 := swSideEffectOrder(99)
	l2 := logSum

	f1 := swFallthroughConst(-2)
	f2 := swFallthroughConst(0)
	f3 := swFallthroughConst(2)
	f4 := swFallthroughConst(9)

	logSum = 0
	fs1 := swFallthroughSideEffect(1)
	fl1 := logSum

	w1 := swWideI64(minInt64)
	w2 := swWideI64(-1 << 50)
	w3 := swWideI64(-1)
	w4 := swWideI64(1)
	w5 := swWideI64(1 << 50)
	w6 := swWideI64(maxInt64)
	w7 := swWideI64(42)

	u1 := swWideU64(0)
	u2 := swWideU64(1 << 63)
	u3 := swWideU64(^uint64(0))
	u4 := swWideU64(7)

	i1 := swI8(-128)*1000 + swI8(-1)*100 + swI8(0)*10 + swI8(127)
	b1 := swU8(0)*10000 + swU8(127)*100 + swU8(128) + swU8(255)

	t1 := swType(41)
	t2 := swType("abc")
	t3 := swType(true)
	t4 := swType(3.14)

	m1 := swMultiKeyPhi(2, 5, 10)
	m2 := swMultiKeyPhi(4, 5, 10)
	m3 := swMultiKeyPhi(9, 5, 10)

	println(r1, l1, r2, l2)
	println(f1, f2, f3, f4, fs1, fl1)
	println(w1, w2, w3, w4, w5, w6, w7)
	println(u1, u2, u3, u4, i1, b1)
	println(t1, t2, t3, t4, m1, m2, m3)
}
`

const switchIR1BWantOut = "100 12 300 123\n7 6 4 99 30 4\n1 2 3 4 5 6 7\n10 20 30 40 1234 112277\n42 13 100 -1 17 15 5\n"

func TestIR1BHIRAndMIRSwitchClassification(t *testing.T) {
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatalf("target.Resolve: %v", err)
	}
	cp, err := frontend.ParseAndCheck(frontend.Config{
		PkgPath:   "main",
		GoVersion: "go1.26",
		Target:    spec,
	}, []frontend.SourceFile{{Name: "main.go", Src: switchIR1BParitySrc}})
	if err != nil {
		t.Fatalf("ParseAndCheck: %v", err)
	}
	pkg := hir.Build(cp)

	hasHIRSwitch := func(name string) bool {
		for _, fs := range pkg.Funcs {
			if pkg.Str(fs.Name) != name {
				continue
			}
			body := pkg.Bodies[fs.ID]
			found := false
			hir.WalkStmts(body.Stmts, func(s *hir.Stmt) bool {
				if s.Kind == hir.StmtSwitch {
					found = true
					return false
				}
				return true
			}, nil)
			return found
		}
		t.Fatalf("func %q not found in HIR", name)
		return false
	}

	hasMIRSwitch := func(name string) bool {
		for _, fs := range pkg.Funcs {
			if pkg.Str(fs.Name) != name {
				continue
			}
			fn, err := mir.BuildFunc(pkg, &fs, pkg.Bodies[fs.ID], spec)
			if err != nil {
				t.Fatalf("mir.BuildFunc(%s): %v", name, err)
			}
			if err := mir.Verify(fn); err != nil {
				t.Fatalf("mir.Verify(%s): %v", name, err)
			}
			for i := range fn.Blocks {
				if fn.Blocks[i].Term == mir.TermSwitch {
					return true
				}
			}
			return false
		}
		return false
	}

	// Pure constant-integer switches MUST lower to StmtSwitch -> TermSwitch.
	for _, fn := range []string{"swFallthroughConst", "swWideI64", "swWideU64", "swI8", "swU8", "swMultiKeyPhi"} {
		if !hasHIRSwitch(fn) {
			t.Errorf("%s: expected HIR StmtSwitch", fn)
		}
		if !hasMIRSwitch(fn) {
			t.Errorf("%s: expected MIR TermSwitch", fn)
		}
	}
	// Side-effecting / type switches MUST stay ordered if/else (NO StmtSwitch / TermSwitch).
	for _, fn := range []string{"swSideEffectOrder", "swFallthroughSideEffect", "swType"} {
		if hasHIRSwitch(fn) {
			t.Errorf("%s: unexpected HIR StmtSwitch on side-effecting/type switch", fn)
		}
		if hasMIRSwitch(fn) {
			t.Errorf("%s: unexpected MIR TermSwitch on side-effecting/type switch", fn)
		}
	}
}

func TestIR1BKovaSwitchExecutionO0O2O3(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("native Kova execution test runs on darwin/linux")
	}
	if !kova.HasReentrantLibKova("") {
		if _, err := exec.LookPath("kova"); err != nil {
			home, _ := os.UserHomeDir()
			if _, stErr := os.Stat(filepath.Join(home, ".local", "bin", "kova")); stErr != nil {
				t.Skip("neither libkova nor kova CLI available")
			}
		}
	}
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatalf("target.Resolve: %v", err)
	}
	rtPath := filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c")

	for _, tc := range []struct {
		name string
		opt  backend.OptLevel
	}{
		{"O0", backend.OptO0},
		{"O2", backend.OptO2},
		{"O3", backend.OptO3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bk := kova.New(spec)
			defer bk.Close()

			binPath := filepath.Join(t.TempDir(), "sw_ir1b_"+tc.name)
			_, err = driver.BuildExecutable(driver.CompileRequest{
				PkgPath:    "main",
				GoVersion:  "go1.26",
				Target:     spec,
				Sources:    []frontend.SourceFile{{Name: "main.go", Src: switchIR1BParitySrc}},
				Backend:    bk,
				Opts:       backend.Options{OptLevel: tc.opt, EmitObject: true},
				RuntimeC:   rtPath,
				OutputPath: binPath,
			})
			if err != nil {
				t.Fatalf("BuildExecutable(kova %s) failed: %v", tc.name, err)
			}
			out, err := exec.Command(binPath).CombinedOutput()
			if err != nil {
				t.Fatalf("run(kova %s) failed: %v\noutput:\n%s", tc.name, err, string(out))
			}
			got := strings.ReplaceAll(string(out), "\r\n", "\n")
			if got != switchIR1BWantOut {
				t.Fatalf("kova %s output mismatch:\ngot:\n%s\nwant:\n%s", tc.name, got, switchIR1BWantOut)
			}
		})
	}
}
