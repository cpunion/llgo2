package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

type suiteRow struct {
	Suite  string  `json:"suite"`
	Name   string  `json:"name"`
	Label  string  `json:"label"`
	MedMs  float64 `json:"median_ms"`
	Extra  string  `json:"extra,omitempty"`
	Err    string  `json:"err,omitempty"`
}

func findLLGo2Bin(cs []compiler, llgo2Root, tmpRoot string) string {
	// detectCompilers already built tmpRoot/llgo2; reuse if present.
	cand := filepath.Join(tmpRoot, "llgo2")
	if _, err := os.Stat(cand); err == nil {
		return cand
	}
	cmd := exec.Command("go", "build", "-o", cand, "./llgo2")
	cmd.Dir = filepath.Join(llgo2Root, "cmd")
	if out, err := cmd.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "failed to build llgo2 CLI: %v\n%s\n", err, string(out))
		return ""
	}
	return cand
}

func suiteBaseEnv(llgo2Root, cacheDir, homeDir string) []string {
	var env []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "GOCACHE=") ||
			strings.HasPrefix(kv, "HOME=") ||
			strings.HasPrefix(kv, "LLGO2_CACHE=") ||
			strings.HasPrefix(kv, "LLGO2_ROOT=") {
			continue
		}
		env = append(env, kv)
	}
	return append(env,
		"GOCACHE="+cacheDir,
		"LLGO2_CACHE="+cacheDir,
		"LLGO2_ROOT="+llgo2Root,
		"HOME="+homeDir,
	)
}

func runTimedBin(ctx context.Context, bin string, env []string, runs int, refOut *string) (float64, error) {
	var samples []float64
	for i := 0; i < runs; i++ {
		cmd := exec.CommandContext(ctx, bin)
		if len(env) > 0 {
			cmd.Env = env
		}
		t0 := time.Now()
		out, err := cmd.CombinedOutput()
		dt := float64(time.Since(t0).Microseconds()) / 1000.0
		if err != nil {
			return 0, fmt.Errorf("run failed: %v: %s", err, trimErr(out))
		}
		got := strings.TrimSpace(string(out))
		if *refOut == "" {
			*refOut = got
		} else if got != *refOut {
			return 0, fmt.Errorf("output mismatch: got %q want %q", got, *refOut)
		}
		samples = append(samples, dt)
	}
	sort.Float64s(samples)
	return samples[len(samples)/2], nil
}

func findMarmotBin(marmotRoot string) (string, string) {
	mBin, _ := exec.LookPath("marmot")
	if mBin == "" && marmotRoot != "" {
		cand := filepath.Join(marmotRoot, "build", "bin", "marmot")
		if _, err := os.Stat(cand); err == nil {
			mBin = cand
		}
	}
	if mBin == "" {
		return "", ""
	}
	root := marmotRoot
	if root == "" {
		if realBin, err := filepath.EvalSymlinks(mBin); err == nil {
			root = filepath.Dir(filepath.Dir(filepath.Dir(realBin)))
		}
	}
	return mBin, root
}

// runCGoSuite benchmarks 20,000,000 calls to a noinline C function across:
// clang -O2 baseline, llgo2 Tier-0 (//llgo:nonblocking), llgo2 -lto, llgo2 Tier-1 (default import "C"), llgo-3254, marmot, and go CGo.
func runCGoSuite(llgo2Root, llgo2Bin, llgoPRBin, llgoPRRoot, marmotRoot, tmpRoot string, runs int) []suiteRow {
	const cgoCalls = 20_000_000
	const cSrc = `#include <stdint.h>
#include <stdio.h>

__attribute__((noinline))
int64_t bench_step(int64_t x) {
    return (x * 6364136223846793005LL + 1442695040888963407LL) >> 17;
}

int main(void) {
    int64_t acc = 1;
    for (int i = 0; i < 20000000; i++) {
        acc = bench_step(acc ^ (int64_t)i);
    }
    printf("%lld\n", (long long)acc);
    return 0;
}
`
	const goCGoSrc = `package main

/*
#include <stdint.h>
__attribute__((noinline))
int64_t bench_step(int64_t x) {
    return (x * 6364136223846793005LL + 1442695040888963407LL) >> 17;
}
*/
import "C"

func main() {
	acc := int64(1)
	for i := 0; i < 20000000; i++ {
		acc = int64(C.bench_step(C.int64_t(acc ^ int64(i))))
	}
	println(acc)
}
`
	const llgo2Tier0Src = `package main

/*
#include <stdint.h>
__attribute__((noinline))
int64_t bench_step(int64_t x) {
    return (x * 6364136223846793005LL + 1442695040888963407LL) >> 17;
}
*/
import "C"

//llgo:nonblocking
//go:linkname benchStepFast C.bench_step
func benchStepFast(x int64) int64

var _ = C.int64_t(0)

func main() {
	acc := int64(1)
	for i := 0; i < 20000000; i++ {
		acc = benchStepFast(acc ^ int64(i))
	}
	println(acc)
}
`

	const llgo2LTOSrc = `package main

/*
#include <stdint.h>
int64_t bench_step(int64_t x) {
    return (x * 6364136223846793005LL + 1442695040888963407LL) >> 17;
}
*/
import "C"

//llgo:nonblocking
//go:linkname benchStepFast C.bench_step
func benchStepFast(x int64) int64

var _ = C.int64_t(0)

func main() {
	acc := int64(1)
	for i := 0; i < 20000000; i++ {
		acc = benchStepFast(acc ^ int64(i))
	}
	println(acc)
}
`

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	suiteDir := filepath.Join(tmpRoot, "suite_cgo")
	cacheDir := filepath.Join(tmpRoot, "suite_cache")
	homeDir := filepath.Join(tmpRoot, "suite_home")
	_ = os.MkdirAll(suiteDir, 0o755)
	_ = os.MkdirAll(cacheDir, 0o755)
	_ = os.MkdirAll(filepath.Join(homeDir, "Library", "Caches"), 0o755)
	env := suiteBaseEnv(llgo2Root, cacheDir, homeDir)

	var refOut string
	var rows []suiteRow

	// 1. clang -O2 baseline
	cFile := filepath.Join(suiteDir, "bench.c")
	cBin := filepath.Join(suiteDir, "bench_c")
	_ = os.WriteFile(cFile, []byte(cSrc), 0o644)
	if out, err := exec.CommandContext(ctx, "clang", "-O2", cFile, "-o", cBin).CombinedOutput(); err != nil {
		rows = append(rows, suiteRow{Suite: "cgo", Name: "clang-O2", Label: "`clang -O2` (pure C)", Err: trimErr(out)})
	} else if ms, err := runTimedBin(ctx, cBin, nil, runs, &refOut); err != nil {
		rows = append(rows, suiteRow{Suite: "cgo", Name: "clang-O2", Label: "`clang -O2` (pure C)", Err: err.Error()})
	} else {
		rows = append(rows, suiteRow{Suite: "cgo", Name: "clang-O2", Label: "`clang -O2` (pure C)", MedMs: ms})
	}

	// 2. llgo2 Tier-0 (//llgo:nonblocking)
	if llgo2Bin != "" {
		t0Dir := filepath.Join(suiteDir, "llgo2_t0")
		_ = os.MkdirAll(t0Dir, 0o755)
		_ = os.WriteFile(filepath.Join(t0Dir, "go.mod"), []byte("module benchcgo\ngo 1.24\n"), 0o644)
		_ = os.WriteFile(filepath.Join(t0Dir, "main.go"), []byte(llgo2Tier0Src), 0o644)
		t0Bin := filepath.Join(suiteDir, "bench_llgo2_t0")
		cmd := exec.CommandContext(ctx, llgo2Bin, "build", "-O", "2", "-o", t0Bin, ".")
		cmd.Dir = t0Dir
		cmd.Env = env
		if out, err := cmd.CombinedOutput(); err != nil {
			rows = append(rows, suiteRow{Suite: "cgo", Name: "llgo2-tier0", Label: "**`llgo2` Tier-0 (`//llgo:nonblocking`)**", Err: trimErr(out)})
		} else if ms, err := runTimedBin(ctx, t0Bin, nil, runs, &refOut); err != nil {
			rows = append(rows, suiteRow{Suite: "cgo", Name: "llgo2-tier0", Label: "**`llgo2` Tier-0 (`//llgo:nonblocking`)**", Err: err.Error()})
		} else {
			rows = append(rows, suiteRow{Suite: "cgo", Name: "llgo2-tier0", Label: "**`llgo2` Tier-0 (`//llgo:nonblocking`)**", MedMs: ms})
		}

		// 2b. llgo2 Joint C+Go ThinLTO (-lto, cross-language C->Go inlining)
		ltoDir := filepath.Join(suiteDir, "llgo2_lto")
		_ = os.MkdirAll(ltoDir, 0o755)
		_ = os.WriteFile(filepath.Join(ltoDir, "go.mod"), []byte("module benchcgo\ngo 1.24\n"), 0o644)
		_ = os.WriteFile(filepath.Join(ltoDir, "main.go"), []byte(llgo2LTOSrc), 0o644)
		ltoBin := filepath.Join(suiteDir, "bench_llgo2_lto")
		cmd = exec.CommandContext(ctx, llgo2Bin, "build", "-O", "2", "-lto", "-o", ltoBin, ".")
		cmd.Dir = ltoDir
		cmd.Env = env
		if out, err := cmd.CombinedOutput(); err != nil {
			rows = append(rows, suiteRow{Suite: "cgo", Name: "llgo2-lto", Label: "**`llgo2 -lto`** (C+Go ThinLTO inline)", Err: trimErr(out)})
		} else if ms, err := runTimedBin(ctx, ltoBin, nil, runs, &refOut); err != nil {
			rows = append(rows, suiteRow{Suite: "cgo", Name: "llgo2-lto", Label: "**`llgo2 -lto`** (C+Go ThinLTO inline)", Err: err.Error()})
		} else {
			rows = append(rows, suiteRow{Suite: "cgo", Name: "llgo2-lto", Label: "**`llgo2 -lto`** (C+Go ThinLTO inline)", MedMs: ms})
		}

		// 3. llgo2 Tier-1 (default safe import "C")
		t1Dir := filepath.Join(suiteDir, "llgo2_t1")
		_ = os.MkdirAll(t1Dir, 0o755)
		_ = os.WriteFile(filepath.Join(t1Dir, "go.mod"), []byte("module benchcgo\ngo 1.24\n"), 0o644)
		_ = os.WriteFile(filepath.Join(t1Dir, "main.go"), []byte(goCGoSrc), 0o644)
		t1Bin := filepath.Join(suiteDir, "bench_llgo2_t1")
		cmd = exec.CommandContext(ctx, llgo2Bin, "build", "-O", "2", "-o", t1Bin, ".")
		cmd.Dir = t1Dir
		cmd.Env = env
		if out, err := cmd.CombinedOutput(); err != nil {
			rows = append(rows, suiteRow{Suite: "cgo", Name: "llgo2-tier1", Label: "**`llgo2` Tier-1 (default `import \"C\"`)**", Err: trimErr(out)})
		} else if ms, err := runTimedBin(ctx, t1Bin, nil, runs, &refOut); err != nil {
			rows = append(rows, suiteRow{Suite: "cgo", Name: "llgo2-tier1", Label: "**`llgo2` Tier-1 (default `import \"C\"`)**", Err: err.Error()})
		} else {
			rows = append(rows, suiteRow{Suite: "cgo", Name: "llgo2-tier1", Label: "**`llgo2` Tier-1 (default `import \"C\"`)**", MedMs: ms})
		}
	}

	// 3a. llgo PR #3254 CGo (if installed)
	if llgoPRBin != "" {
		if _, stErr := os.Stat(llgoPRBin); stErr == nil {
			lDir := filepath.Join(suiteDir, "llgo3254_cgo")
			_ = os.MkdirAll(lDir, 0o755)
			_ = os.WriteFile(filepath.Join(lDir, "go.mod"), []byte("module benchcgo\ngo 1.24\n"), 0o644)
			_ = os.WriteFile(filepath.Join(lDir, "main.go"), []byte(goCGoSrc), 0o644)
			lOut := filepath.Join(suiteDir, "bench_llgo3254_cgo")
			cmd := exec.CommandContext(ctx, llgoPRBin, "build", "-o", lOut, ".")
			cmd.Dir = lDir
			lEnv := append([]string(nil), env...)
			if llgoPRRoot != "" {
				lEnv = setEnv(lEnv, "LLGO_ROOT", llgoPRRoot)
			}
			if _, stErr := os.Stat("/opt/homebrew/opt/llvm@22/bin/clang++"); stErr == nil {
				lEnv = prependPath(lEnv, "/opt/homebrew/opt/llvm@22/bin")
			}
			if _, stErr := os.Stat("/opt/homebrew/opt/lld@22/bin/ld64.lld"); stErr == nil {
				lEnv = prependPath(lEnv, "/opt/homebrew/opt/lld@22/bin")
			}
			cmd.Env = lEnv
			if out, err := cmd.CombinedOutput(); err != nil {
				rows = append(rows, suiteRow{Suite: "cgo", Name: "llgo-3254-cgo", Label: "`llgo-3254` (`import \"C\"`)", Err: trimErr(out)})
			} else if ms, err := runTimedBin(ctx, lOut, nil, runs, &refOut); err != nil {
				rows = append(rows, suiteRow{Suite: "cgo", Name: "llgo-3254-cgo", Label: "`llgo-3254` (`import \"C\"`)", Err: err.Error()})
			} else {
				rows = append(rows, suiteRow{Suite: "cgo", Name: "llgo-3254-cgo", Label: "`llgo-3254` (`import \"C\"`)", MedMs: ms})
			}
		}
	}

	// 3b. marmot CGo (if installed)
	if mBin, mRoot := findMarmotBin(marmotRoot); mBin != "" {
		mDir := filepath.Join(suiteDir, "marmot_cgo")
		_ = os.MkdirAll(mDir, 0o755)
		_ = os.WriteFile(filepath.Join(mDir, "go.mod"), []byte("module benchcgo\ngo 1.24\n"), 0o644)
		_ = os.WriteFile(filepath.Join(mDir, "main.go"), []byte(goCGoSrc), 0o644)
		mOut := filepath.Join(suiteDir, "bench_marmot_cgo")
		cmd := exec.CommandContext(ctx, mBin, "build", "-o", mOut, ".")
		cmd.Dir = mDir
		mEnv := append([]string(nil), env...)
		if mRoot != "" {
			mEnv = setEnv(mEnv, "MARMOT_ROOT", mRoot)
		}
		cmd.Env = mEnv
		if out, err := cmd.CombinedOutput(); err != nil {
			rows = append(rows, suiteRow{Suite: "cgo", Name: "marmot-cgo", Label: "`marmot` (`import \"C\"`)", Err: trimErr(out)})
		} else if ms, err := runTimedBin(ctx, mOut, nil, runs, &refOut); err != nil {
			rows = append(rows, suiteRow{Suite: "cgo", Name: "marmot-cgo", Label: "`marmot` (`import \"C\"`)", Err: err.Error()})
		} else {
			rows = append(rows, suiteRow{Suite: "cgo", Name: "marmot-cgo", Label: "`marmot` (`import \"C\"`)", MedMs: ms})
		}
	}

	// 4. Official Go CGo
	if goBin, err := exec.LookPath("go"); err == nil {
		gDir := filepath.Join(suiteDir, "go_cgo")
		_ = os.MkdirAll(gDir, 0o755)
		_ = os.WriteFile(filepath.Join(gDir, "go.mod"), []byte("module benchcgo\ngo 1.24\n"), 0o644)
		_ = os.WriteFile(filepath.Join(gDir, "main.go"), []byte(goCGoSrc), 0o644)
		gBin := filepath.Join(suiteDir, "bench_go_cgo")
		cmd := exec.CommandContext(ctx, goBin, "build", "-o", gBin, ".")
		cmd.Dir = gDir
		cmd.Env = append(env, "CGO_ENABLED=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			rows = append(rows, suiteRow{Suite: "cgo", Name: "go-cgo", Label: "`go` (`import \"C\"`)", Err: trimErr(out)})
		} else if ms, err := runTimedBin(ctx, gBin, nil, runs, &refOut); err != nil {
			rows = append(rows, suiteRow{Suite: "cgo", Name: "go-cgo", Label: "`go` (`import \"C\"`)", Err: err.Error()})
		} else {
			rows = append(rows, suiteRow{Suite: "cgo", Name: "go-cgo", Label: "`go` (`import \"C\"`)", MedMs: ms})
		}
	}

	fmt.Printf("## Suite: C / CGo Call Overhead (20,000,000 calls, stdout verified `%s`)\n\n", refOut)
	fmt.Println("| Implementation | Median (ms) | Per-Call (ns) |")
	fmt.Println("|---|---:|---:|")
	for _, r := range rows {
		if r.Err != "" {
			fmt.Printf("| %s | N/A | (%s) |\n", r.Label, r.Err)
			continue
		}
		nsPerCall := (r.MedMs * 1e6) / float64(cgoCalls)
		fmt.Printf("| %s | %.2f ms | %.2f ns/call |\n", r.Label, r.MedMs, nsPerCall)
	}
	fmt.Println()
	return rows
}

// runSIMDSuite benchmarks Go 1.27 simd/archsimd Float32x4 FMA dot product (163.84M FMAs)
// across safe Go slices and pointer arrays vs clang -O2 and official go (GOEXPERIMENT=simd).
func runSIMDSuite(llgo2Root, llgo2Bin, tmpRoot string, runs int) []suiteRow {
	const cSimdSrc = `#include <stdio.h>
#include <stdlib.h>
#if defined(__aarch64__) || defined(__arm64__)
#include <arm_neon.h>
__attribute__((noinline))
float dot_simd(const float* a, const float* b, int n) {
    float32x4_t acc0 = vdupq_n_f32(0.0f);
    float32x4_t acc1 = vdupq_n_f32(0.0f);
    float32x4_t acc2 = vdupq_n_f32(0.0f);
    float32x4_t acc3 = vdupq_n_f32(0.0f);
    for (int i = 0; i + 16 <= n; i += 16) {
        acc0 = vfmaq_f32(acc0, vld1q_f32(a + i), vld1q_f32(b + i));
        acc1 = vfmaq_f32(acc1, vld1q_f32(a + i + 4), vld1q_f32(b + i + 4));
        acc2 = vfmaq_f32(acc2, vld1q_f32(a + i + 8), vld1q_f32(b + i + 8));
        acc3 = vfmaq_f32(acc3, vld1q_f32(a + i + 12), vld1q_f32(b + i + 12));
    }
    float32x4_t sum = vaddq_f32(vaddq_f32(acc0, acc1), vaddq_f32(acc2, acc3));
    return vgetq_lane_f32(sum, 0) + vgetq_lane_f32(sum, 1) + vgetq_lane_f32(sum, 2) + vgetq_lane_f32(sum, 3);
}
#else
__attribute__((noinline))
float dot_simd(const float* a, const float* b, int n) {
    float s = 0.0f;
    for (int i = 0; i < n; i++) s += a[i] * b[i];
    return s;
}
#endif

int main(void) {
    const int n = 16384;
    float* a = (float*)malloc(sizeof(float) * n);
    float* b = (float*)malloc(sizeof(float) * n);
    for (int i = 0; i < n; i++) {
        a[i] = (float)((i % 17) + 1) * 0.25f;
        b[i] = (float)((i % 13) + 1) * 0.5f;
    }
    double total = 0;
    for (int r = 0; r < 10000; r++) {
        __asm__ volatile("" : "+r"(a), "+r"(b) :: "memory");
        total += (double)dot_simd(a, b, n);
    }
    printf("%.0f\n", total);
    return 0;
}
`
	const goSafeSrc = `package main

import "simd/archsimd"

//go:noinline
func dotSIMDSafe(a, b []float32) float32 {
	if len(b) < len(a) {
		return 0
	}
	var acc0, acc1, acc2, acc3 archsimd.Float32x4
	n := len(a)
	for i := 0; i+16 <= n; i += 16 {
		acc0 = archsimd.LoadFloat32x4(a[i:]).MulAdd(archsimd.LoadFloat32x4(b[i:]), acc0)
		acc1 = archsimd.LoadFloat32x4(a[i+4:]).MulAdd(archsimd.LoadFloat32x4(b[i+4:]), acc1)
		acc2 = archsimd.LoadFloat32x4(a[i+8:]).MulAdd(archsimd.LoadFloat32x4(b[i+8:]), acc2)
		acc3 = archsimd.LoadFloat32x4(a[i+12:]).MulAdd(archsimd.LoadFloat32x4(b[i+12:]), acc3)
	}
	sum := acc0.Add(acc1).Add(acc2.Add(acc3))
	return sum.GetElem(0) + sum.GetElem(1) + sum.GetElem(2) + sum.GetElem(3)
}

func main() {
	const n = 16384
	a := make([]float32, n)
	b := make([]float32, n)
	for i := 0; i < n; i++ {
		a[i] = float32((i%17)+1) * 0.25
		b[i] = float32((i%13)+1) * 0.5
	}
	var total float64
	for r := 0; r < 10000; r++ {
		total += float64(dotSIMDSafe(a, b))
	}
	println(int64(total))
}
`
	const goPtrSrc = `package main

import (
	"simd/archsimd"
	"unsafe"
)

//go:noinline
func dotSIMDPtr(a, b []float32) float32 {
	if len(b) < len(a) {
		return 0
	}
	var acc0, acc1, acc2, acc3 archsimd.Float32x4
	n := len(a)
	pa := unsafe.Pointer(unsafe.SliceData(a))
	pb := unsafe.Pointer(unsafe.SliceData(b))
	for i := 0; i+16 <= n; i += 16 {
		off := uintptr(i) * 4
		acc0 = archsimd.LoadFloat32x4Array((*[4]float32)(unsafe.Add(pa, off))).MulAdd(archsimd.LoadFloat32x4Array((*[4]float32)(unsafe.Add(pb, off))), acc0)
		acc1 = archsimd.LoadFloat32x4Array((*[4]float32)(unsafe.Add(pa, off+16))).MulAdd(archsimd.LoadFloat32x4Array((*[4]float32)(unsafe.Add(pb, off+16))), acc1)
		acc2 = archsimd.LoadFloat32x4Array((*[4]float32)(unsafe.Add(pa, off+32))).MulAdd(archsimd.LoadFloat32x4Array((*[4]float32)(unsafe.Add(pb, off+32))), acc2)
		acc3 = archsimd.LoadFloat32x4Array((*[4]float32)(unsafe.Add(pa, off+48))).MulAdd(archsimd.LoadFloat32x4Array((*[4]float32)(unsafe.Add(pb, off+48))), acc3)
	}
	sum := acc0.Add(acc1).Add(acc2.Add(acc3))
	return sum.GetElem(0) + sum.GetElem(1) + sum.GetElem(2) + sum.GetElem(3)
}

func main() {
	const n = 16384
	a := make([]float32, n)
	b := make([]float32, n)
	for i := 0; i < n; i++ {
		a[i] = float32((i%17)+1) * 0.25
		b[i] = float32((i%13)+1) * 0.5
	}
	var total float64
	for r := 0; r < 10000; r++ {
		total += float64(dotSIMDPtr(a, b))
	}
	println(int64(total))
}
`

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	suiteDir := filepath.Join(tmpRoot, "suite_simd")
	cacheDir := filepath.Join(tmpRoot, "suite_cache")
	homeDir := filepath.Join(tmpRoot, "suite_home")
	_ = os.MkdirAll(suiteDir, 0o755)
	_ = os.MkdirAll(cacheDir, 0o755)
	_ = os.MkdirAll(filepath.Join(homeDir, "Library", "Caches"), 0o755)
	env := suiteBaseEnv(llgo2Root, cacheDir, homeDir)

	var refOut string
	var rows []suiteRow

	// 1. clang -O2 NEON baseline
	cFile := filepath.Join(suiteDir, "simd.c")
	cBin := filepath.Join(suiteDir, "simd_c")
	_ = os.WriteFile(cFile, []byte(cSimdSrc), 0o644)
	if out, err := exec.CommandContext(ctx, "clang", "-O2", cFile, "-o", cBin).CombinedOutput(); err != nil {
		rows = append(rows, suiteRow{Suite: "simd", Name: "clang-O2", Label: "`clang -O2` (NEON C)", Err: trimErr(out)})
	} else if ms, err := runTimedBin(ctx, cBin, nil, runs, &refOut); err != nil {
		rows = append(rows, suiteRow{Suite: "simd", Name: "clang-O2", Label: "`clang -O2` (NEON C)", Err: err.Error()})
	} else {
		rows = append(rows, suiteRow{Suite: "simd", Name: "clang-O2", Label: "`clang -O2` (NEON C)", MedMs: ms})
	}

	variants := []struct {
		id    string
		label string
		src   string
	}{
		{"safe-slice", "Safe Go slice (`LoadFloat32x4(a[i:])`)", goSafeSrc},
		{"ptr-array", "Pointer array (`LoadFloat32x4Array`)", goPtrSrc},
	}

	goBin, _ := exec.LookPath("go")
	for _, v := range variants {
		if llgo2Bin != "" {
			d := filepath.Join(suiteDir, "llgo2_"+v.id)
			_ = os.MkdirAll(d, 0o755)
			_ = os.WriteFile(filepath.Join(d, "go.mod"), []byte("module benchsimd\ngo 1.27\n"), 0o644)
			_ = os.WriteFile(filepath.Join(d, "main.go"), []byte(v.src), 0o644)
			bin := filepath.Join(suiteDir, "llgo2_"+v.id+"_bin")
			cmd := exec.CommandContext(ctx, llgo2Bin, "build", "-O", "2", "-tags", "goexperiment.simd", "-o", bin, ".")
			cmd.Dir = d
			cmd.Env = env
			lbl := "**`llgo2 -O2`** — " + v.label
			if out, err := cmd.CombinedOutput(); err != nil {
				rows = append(rows, suiteRow{Suite: "simd", Name: "llgo2-" + v.id, Label: lbl, Err: trimErr(out)})
			} else if ms, err := runTimedBin(ctx, bin, nil, runs, &refOut); err != nil {
				rows = append(rows, suiteRow{Suite: "simd", Name: "llgo2-" + v.id, Label: lbl, Err: err.Error()})
			} else {
				rows = append(rows, suiteRow{Suite: "simd", Name: "llgo2-" + v.id, Label: lbl, MedMs: ms})
			}
		}
		if goBin != "" {
			d := filepath.Join(suiteDir, "go_"+v.id)
			_ = os.MkdirAll(d, 0o755)
			_ = os.WriteFile(filepath.Join(d, "go.mod"), []byte("module benchsimd\ngo 1.27\n"), 0o644)
			_ = os.WriteFile(filepath.Join(d, "main.go"), []byte(v.src), 0o644)
			bin := filepath.Join(suiteDir, "go_"+v.id+"_bin")
			cmd := exec.CommandContext(ctx, goBin, "build", "-o", bin, ".")
			cmd.Dir = d
			cmd.Env = append(env, "GOEXPERIMENT=simd")
			lbl := "`go` (`GOEXPERIMENT=simd`) — " + v.label
			if out, err := cmd.CombinedOutput(); err != nil {
				rows = append(rows, suiteRow{Suite: "simd", Name: "go-" + v.id, Label: lbl, Err: trimErr(out)})
			} else if ms, err := runTimedBin(ctx, bin, nil, runs, &refOut); err != nil {
				rows = append(rows, suiteRow{Suite: "simd", Name: "go-" + v.id, Label: lbl, Err: err.Error()})
			} else {
				rows = append(rows, suiteRow{Suite: "simd", Name: "go-" + v.id, Label: lbl, MedMs: ms})
			}
		}
	}

	fmt.Printf("## Suite: Go 1.27 Native SIMD (`simd/archsimd` Float32x4 FMA, 163.84M FMAs, stdout verified `%s`)\n\n", refOut)
	fmt.Println("| Variant | Median (ms) |")
	fmt.Println("|---|---:|")
	for _, r := range rows {
		if r.Err != "" {
			fmt.Printf("| %s | N/A (%s) |\n", r.Label, r.Err)
			continue
		}
		fmt.Printf("| %s | %.2f ms |\n", r.Label, r.MedMs)
	}
	fmt.Println()
	return rows
}

// runContentionSuite benchmarks high-contention RWMutex + map workload (issue79186-style:
// 256 goroutines, 51.2M ops, GOMAXPROCS=2) comparing official go, llgo-3254, marmot, and llgo2 -O2.
func runContentionSuite(llgo2Root, llgo2Bin, llgoPRBin, llgoPRRoot, marmotRoot, tmpRoot string, runs int) []suiteRow {
	const contentionSrc = `package main

import (
	"runtime"
	"sync"
)

func main() {
	runtime.GOMAXPROCS(2)
	const (
		goroutines = 256
		iters      = 200000
	)
	var mu sync.RWMutex
	m := make(map[int]int, 64)
	for i := 0; i < 64; i++ {
		m[i] = i
	}
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for g := 0; g < goroutines; g++ {
		go func(id int) {
			defer wg.Done()
			sum := 0
			for i := 0; i < iters; i++ {
				if i&63 == 0 {
					mu.Lock()
					m[(id+i)&63] = id + i
					mu.Unlock()
				} else {
					mu.RLock()
					sum += m[(id+i)&63]
					mu.RUnlock()
				}
			}
			if sum == -1 {
				println(sum)
			}
		}(g)
	}
	wg.Wait()
	println("CONTENTION_OK")
}
`

	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()

	suiteDir := filepath.Join(tmpRoot, "suite_contention")
	cacheDir := filepath.Join(tmpRoot, "suite_cache")
	homeDir := filepath.Join(tmpRoot, "suite_home")
	_ = os.MkdirAll(suiteDir, 0o755)
	_ = os.MkdirAll(cacheDir, 0o755)
	_ = os.MkdirAll(filepath.Join(homeDir, "Library", "Caches"), 0o755)
	env := suiteBaseEnv(llgo2Root, cacheDir, homeDir)

	var refOut string
	var rows []suiteRow
	// Cap contention runs at 3 to keep runtime bounded while taking a clean median.
	cRuns := runs
	if cRuns > 3 {
		cRuns = 3
	}

	if goBin, err := exec.LookPath("go"); err == nil {
		d := filepath.Join(suiteDir, "go")
		_ = os.MkdirAll(d, 0o755)
		_ = os.WriteFile(filepath.Join(d, "go.mod"), []byte("module benchcont\ngo 1.24\n"), 0o644)
		_ = os.WriteFile(filepath.Join(d, "main.go"), []byte(contentionSrc), 0o644)
		bin := filepath.Join(suiteDir, "go_bin")
		cmd := exec.CommandContext(ctx, goBin, "build", "-o", bin, ".")
		cmd.Dir = d
		cmd.Env = env
		if out, err := cmd.CombinedOutput(); err != nil {
			rows = append(rows, suiteRow{Suite: "contention", Name: "go", Label: "`go`", Err: trimErr(out)})
		} else if ms, err := runTimedBin(ctx, bin, nil, cRuns, &refOut); err != nil {
			rows = append(rows, suiteRow{Suite: "contention", Name: "go", Label: "`go`", Err: err.Error()})
		} else {
			rows = append(rows, suiteRow{Suite: "contention", Name: "go", Label: "`go`", MedMs: ms})
		}
	}

	if llgo2Bin != "" {
		d := filepath.Join(suiteDir, "llgo2")
		_ = os.MkdirAll(d, 0o755)
		_ = os.WriteFile(filepath.Join(d, "go.mod"), []byte("module benchcont\ngo 1.24\n"), 0o644)
		_ = os.WriteFile(filepath.Join(d, "main.go"), []byte(contentionSrc), 0o644)
		bin := filepath.Join(suiteDir, "llgo2_bin")
		cmd := exec.CommandContext(ctx, llgo2Bin, "build", "-O", "2", "-o", bin, ".")
		cmd.Dir = d
		cmd.Env = env
		if out, err := cmd.CombinedOutput(); err != nil {
			rows = append(rows, suiteRow{Suite: "contention", Name: "llgo2-O2", Label: "**`llgo2 -O2`**", Err: trimErr(out)})
		} else if ms, err := runTimedBin(ctx, bin, nil, cRuns, &refOut); err != nil {
			rows = append(rows, suiteRow{Suite: "contention", Name: "llgo2-O2", Label: "**`llgo2 -O2`**", Err: err.Error()})
		} else {
			rows = append(rows, suiteRow{Suite: "contention", Name: "llgo2-O2", Label: "**`llgo2 -O2`**", MedMs: ms})
		}
	}

	if llgoPRBin != "" {
		if _, stErr := os.Stat(llgoPRBin); stErr == nil {
			d := filepath.Join(suiteDir, "llgo3254")
			_ = os.MkdirAll(d, 0o755)
			_ = os.WriteFile(filepath.Join(d, "go.mod"), []byte("module benchcont\ngo 1.24\n"), 0o644)
			_ = os.WriteFile(filepath.Join(d, "main.go"), []byte(contentionSrc), 0o644)
			bin := filepath.Join(suiteDir, "llgo3254_bin")
			cmd := exec.CommandContext(ctx, llgoPRBin, "build", "-o", bin, ".")
			cmd.Dir = d
			lEnv := append([]string(nil), env...)
			if llgoPRRoot != "" {
				lEnv = setEnv(lEnv, "LLGO_ROOT", llgoPRRoot)
			}
			if _, stErr := os.Stat("/opt/homebrew/opt/llvm@22/bin/clang++"); stErr == nil {
				lEnv = prependPath(lEnv, "/opt/homebrew/opt/llvm@22/bin")
			}
			if _, stErr := os.Stat("/opt/homebrew/opt/lld@22/bin/ld64.lld"); stErr == nil {
				lEnv = prependPath(lEnv, "/opt/homebrew/opt/lld@22/bin")
			}
			cmd.Env = lEnv
			if out, err := cmd.CombinedOutput(); err != nil {
				rows = append(rows, suiteRow{Suite: "contention", Name: "llgo-3254", Label: "`llgo-3254`", Err: trimErr(out)})
			} else if ms, err := runTimedBin(ctx, bin, nil, cRuns, &refOut); err != nil {
				rows = append(rows, suiteRow{Suite: "contention", Name: "llgo-3254", Label: "`llgo-3254`", Err: err.Error()})
			} else {
				rows = append(rows, suiteRow{Suite: "contention", Name: "llgo-3254", Label: "`llgo-3254`", MedMs: ms})
			}
		}
	}

	if mBin, mRoot := findMarmotBin(marmotRoot); mBin != "" {
		d := filepath.Join(suiteDir, "marmot")
		_ = os.MkdirAll(d, 0o755)
		_ = os.WriteFile(filepath.Join(d, "go.mod"), []byte("module benchcont\ngo 1.24\n"), 0o644)
		_ = os.WriteFile(filepath.Join(d, "main.go"), []byte(contentionSrc), 0o644)
		bin := filepath.Join(suiteDir, "marmot_bin")
		cmd := exec.CommandContext(ctx, mBin, "build", "-o", bin, ".")
		cmd.Dir = d
		mEnv := append([]string(nil), env...)
		if mRoot != "" {
			mEnv = setEnv(mEnv, "MARMOT_ROOT", mRoot)
		}
		cmd.Env = mEnv
		if out, err := cmd.CombinedOutput(); err != nil {
			rows = append(rows, suiteRow{Suite: "contention", Name: "marmot", Label: "`marmot`", Err: trimErr(out)})
		} else if ms, err := runTimedBin(ctx, bin, nil, cRuns, &refOut); err != nil {
			rows = append(rows, suiteRow{Suite: "contention", Name: "marmot", Label: "`marmot`", Err: err.Error()})
		} else {
			rows = append(rows, suiteRow{Suite: "contention", Name: "marmot", Label: "`marmot`", MedMs: ms})
		}
	}

	fmt.Printf("## Suite: High-Contention `RWMutex` + Map (256 goroutines, 51.2M ops, `GOMAXPROCS=2`, %s/%s)\n\n", runtime.GOOS, runtime.GOARCH)
	fmt.Println("| Compiler | Median (ms) |")
	fmt.Println("|---|---:|")
	for _, r := range rows {
		if r.Err != "" {
			fmt.Printf("| %s | N/A (%s) |\n", r.Label, r.Err)
			continue
		}
		fmt.Printf("| %s | %.1f ms |\n", r.Label, r.MedMs)
	}
	fmt.Println()
	return rows
}
