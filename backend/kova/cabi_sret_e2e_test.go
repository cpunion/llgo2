package kova_test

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
	"github.com/xgo-dev/llgo2/backend/kova"
	"github.com/xgo-dev/llgo2/driver"
	"github.com/xgo-dev/llgo2/target"
)

// TestKovaCABI_NativeInterop_SRet_HFA_Pair_Variadic locks P0-1 C ABI correctness
// on real native execution across -O0, -O2, and -O3:
//   - 24B (3 x int64) sret return + by-value struct arg
//   - 40B (5 x float64) non-HFA sret return + by-value struct arg
//   - 16B (2 x float64) HFA struct arg + return
//   - 8B  (2 x int32) packed struct arg + return
//   - variadic C calls with integer + double promotions
func TestKovaCABI_NativeInterop_SRet_HFA_Pair_Variadic(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("native C ABI execution test targets darwin/linux")
	}
	if !kova.HasReentrantLibKova("") {
		if _, err := exec.LookPath("kova"); err != nil {
			home, _ := os.UserHomeDir()
			if _, stErr := os.Stat(filepath.Join(home, ".local", "bin", "kova")); stErr != nil {
				t.Skip("neither libkova nor kova CLI available")
			}
		}
	}

	cSrc := `#include <stdint.h>
#include <stdarg.h>

typedef struct { double x; double y; } Point;
typedef struct { int32_t a; int32_t b; } Pair;
typedef struct { int64_t a; int64_t b; int64_t c; } Big;
typedef struct { double a, b, c, d, e; } Vec5;

Point cabi_add_point(Point a, Point b) {
    Point r = { a.x + b.x, a.y + b.y };
    return r;
}

Pair cabi_swap_pair(Pair p) {
    Pair r = { p.b + 10, p.a + 20 };
    return r;
}

Big cabi_scale_big(Big x, int64_t k) {
    Big r = { x.a * k, x.b * k + 1, x.c * k + 2 };
    return r;
}

Vec5 cabi_scale_vec5(Vec5 v, double s) {
    Vec5 r = { v.a * s, v.b * s, v.c * s, v.d * s, v.e * s };
    return r;
}

int64_t cabi_sum_varargs(int32_t n, ...) {
    va_list ap;
    va_start(ap, n);
    int64_t sum = 0;
    for (int32_t i = 0; i < n; i++) {
        sum += (int64_t)va_arg(ap, int32_t);
    }
    double bonus = va_arg(ap, double);
    va_end(ap);
    return sum + (int64_t)bonus;
}
`
	goSrc := `package main

type Point struct {
	X float64
	Y float64
}

type Pair struct {
	A int32
	B int32
}

type Big struct {
	A int64
	B int64
	C int64
}

type Vec5 struct {
	A, B, C, D, E float64
}

//go:linkname cabiAddPoint C.cabi_add_point
func cabiAddPoint(a, b Point) Point

//go:linkname cabiSwapPair C.cabi_swap_pair
func cabiSwapPair(p Pair) Pair

//go:linkname cabiScaleBig C.cabi_scale_big
func cabiScaleBig(x Big, k int64) Big

//go:linkname cabiScaleVec5 C.cabi_scale_vec5
func cabiScaleVec5(v Vec5, s float64) Vec5

//go:linkname cabiSumVarargs C.cabi_sum_varargs
func cabiSumVarargs(n int32, args ...any) int64

func main() {
	p := cabiAddPoint(Point{X: 1.5, Y: 2.25}, Point{X: 3.0, Y: 4.5})
	pr := cabiSwapPair(Pair{A: 7, B: 9})
	bg := cabiScaleBig(Big{A: 10, B: 20, C: 30}, 3)
	v5 := cabiScaleVec5(Vec5{A: 1, B: 2, C: 3, D: 4, E: 5}, 2.5)
	va := cabiSumVarargs(3, int32(10), int32(20), int32(30), float64(7.0))
	if p.X == 4.5 && p.Y == 6.75 &&
		pr.A == 19 && pr.B == 27 &&
		bg.A == 30 && bg.B == 61 && bg.C == 92 &&
		v5.A == 2.5 && v5.B == 5.0 && v5.C == 7.5 && v5.D == 10.0 && v5.E == 12.5 &&
		va == 67 {
		println("OK")
	} else {
		println("MISMATCH")
	}
}
`
	tmp := t.TempDir()
	pkgDir := filepath.Join(tmp, "app")
	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "go.mod"), []byte("module cabikovatest\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "cabi_probe.c"), []byte(cSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "main.go"), []byte(goSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	rtPath, err := filepath.Abs(filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c"))
	if err != nil {
		t.Fatal(err)
	}
	be := kova.New(spec)
	defer be.Close()
	cacheDir := filepath.Join(tmp, "cache")

	for _, opt := range []struct {
		name  string
		level backend.OptLevel
	}{
		{"O0", backend.OptO0},
		{"O2", backend.OptO2},
		{"O3", backend.OptO3},
	} {
		t.Run(opt.name, func(t *testing.T) {
			outBin := filepath.Join(tmp, "app_"+opt.name)
			_, err := driver.BuildModule(driver.BuildModuleRequest{
				ModuleDir:  pkgDir,
				EntryPkg:   ".",
				OutputPath: outBin,
				CacheDir:   cacheDir,
				Target:     spec,
				Backend:    be,
				GOROOT:     runtime.GOROOT(),
				RuntimeC:   rtPath,
				Opts:       backend.Options{OptLevel: opt.level},
			})
			if err != nil {
				t.Fatalf("BuildModule (%s) failed: %v", opt.name, err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			out, err := exec.CommandContext(ctx, outBin).CombinedOutput()
			if err != nil {
				t.Fatalf("run (%s) failed: %v\n%s", opt.name, err, string(out))
			}
			if got := strings.TrimSpace(string(out)); got != "OK" {
				t.Fatalf("run (%s) output = %q, want OK", opt.name, got)
			}
		})
	}
}
