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

func TestM10CABIStructByValueInterop(t *testing.T) {
	tmp := t.TempDir()
	pkgDir := filepath.Join(tmp, "app")
	wrapDir := filepath.Join(pkgDir, "_wrap")
	if err := os.MkdirAll(wrapDir, 0o755); err != nil {
		t.Fatal(err)
	}

	cSrc := `#include <stdint.h>

typedef struct { double x; double y; } Point;
typedef struct { int32_t a; int32_t b; } Pair;
typedef struct { int64_t a; int64_t b; int64_t c; } Big;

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
`
	goSrc := `package main

import "fmt"

const LLGoFiles = "-O2: _wrap/cabi_demo.c"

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

//go:linkname cabiAddPoint C.cabi_add_point
func cabiAddPoint(a, b Point) Point

//go:linkname cabiSwapPair C.cabi_swap_pair
func cabiSwapPair(p Pair) Pair

//go:linkname cabiScaleBig C.cabi_scale_big
func cabiScaleBig(x Big, k int64) Big

func main() {
	p := cabiAddPoint(Point{X: 1.5, Y: 2.25}, Point{X: 3.0, Y: 4.5})
	pr := cabiSwapPair(Pair{A: 7, B: 9})
	bg := cabiScaleBig(Big{A: 10, B: 20, C: 30}, 3)
	fmt.Printf("pt=%g,%g pair=%d,%d big=%d,%d,%d\n", p.X, p.Y, pr.A, pr.B, bg.A, bg.B, bg.C)
}
`
	if err := os.WriteFile(filepath.Join(pkgDir, "go.mod"), []byte("module cabidemo\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wrapDir, "cabi_demo.c"), []byte(cSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "main.go"), []byte(goSrc), 0o644); err != nil {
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
		t.Fatalf("BuildModule failed: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, outBin).CombinedOutput()
	if err != nil {
		t.Fatalf("run failed: %v\n%s", err, string(out))
	}
	want := "pt=4.5,6.75 pair=19,27 big=30,61,92\n"
	got := strings.ReplaceAll(string(out), "\r\n", "\n")
	if got != want {
		t.Fatalf("CABI struct interop mismatch: got %q want %q", string(out), want)
	}
}

func TestM10ParallelDAGAndWarmExportCache(t *testing.T) {
	tmp := t.TempDir()
	pkgDir := filepath.Join(tmp, "app")
	cacheDir := filepath.Join(tmp, "cache")
	if err := os.MkdirAll(filepath.Join(pkgDir, "sub1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(pkgDir, "sub2"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(pkgDir, "go.mod"), []byte("module parapp\n\ngo 1.24\n"), 0o644)
	_ = os.WriteFile(filepath.Join(pkgDir, "sub1", "s1.go"), []byte("package sub1\nfunc Double(x int) int { return x * 2 }\n"), 0o644)
	_ = os.WriteFile(filepath.Join(pkgDir, "sub2", "s2.go"), []byte("package sub2\nfunc Triple(x int) int { return x * 3 }\n"), 0o644)
	mainSrc1 := `package main
import (
	"bytes"
	"fmt"
	"parapp/sub1"
	"parapp/sub2"
)
func main() {
	var b bytes.Buffer
	b.WriteString("ok")
	fmt.Printf("%s:%d\n", b.String(), sub1.Double(5)+sub2.Triple(4))
}
`
	_ = os.WriteFile(filepath.Join(pkgDir, "main.go"), []byte(mainSrc1), 0o644)

	spec, _ := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	be, err := llvm.New(spec, backend.OptO2, true)
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()

	outBin := filepath.Join(tmp, "app_bin")
	req := driver.BuildModuleRequest{
		ModuleDir:  pkgDir,
		EntryPkg:   ".",
		OutputPath: outBin,
		CacheDir:   cacheDir,
		Target:     spec,
		Backend:    be,
		GOROOT:     runtime.GOROOT(),
		RuntimeC:   runtimeCPath(t),
		Opts:       backend.Options{OptLevel: backend.OptO2},
	}

	// Cold build (parallel DAG across all cores!)
	st1, err := driver.BuildModule(req)
	if err != nil {
		t.Fatalf("cold BuildModule failed: %v", err)
	}
	out1, err := exec.Command(outBin).CombinedOutput()
	if err != nil || strings.TrimSpace(string(out1)) != "ok:22" {
		t.Fatalf("cold run mismatch: err=%v out=%q", err, string(out1))
	}

	// Warm build after editing main.go only!
	mainSrc2 := strings.Replace(mainSrc1, "sub1.Double(5)", "sub1.Double(10)", 1)
	_ = os.WriteFile(filepath.Join(pkgDir, "main.go"), []byte(mainSrc2), 0o644)
	st2, err := driver.BuildModule(req)
	if err != nil {
		t.Fatalf("warm BuildModule failed: %v", err)
	}
	if st2.CacheHits != st1.TotalPackages-1 || st2.CacheMisses != 1 {
		t.Fatalf("expected warm build to hit %d/%d cached pkgs, got hits=%d misses=%d",
			st1.TotalPackages-1, st1.TotalPackages, st2.CacheHits, st2.CacheMisses)
	}
	out2, err := exec.Command(outBin).CombinedOutput()
	if err != nil || strings.TrimSpace(string(out2)) != "ok:32" {
		t.Fatalf("warm run mismatch: err=%v out=%q", err, string(out2))
	}
}
