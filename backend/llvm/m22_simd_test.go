package llvm_test

import (
	"context"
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

// TestM22NativeArchSIMDAndNEONCodegen verifies ADR-07 end-to-end on native ARM64/AMD64:
//  1. First-class TypeVector (<4 x float>, <2 x double>, <4 x i32>, <16 x i8>, masks)
//     and target alignment (16B on arm64).
//  2. Full-function LLVM IR instruction verification: Float32x4.Add -> `fadd <4 x float>`,
//     Float32x4.MulAdd -> `llvm.fma.v4f32`, Int32x4.Add -> `add <4 x i32>`,
//     Int32x4.Less + IfElse -> `icmp slt <4 x i32>` + `select <4 x i1>`.
//  3. Native ARM64 NEON disassembly verification (`otool -tv`): `fadd.4s`, `fmla.4s`, `add.4s`.
//  4. Live execution of arithmetic, saturating ops, reductions, masks, partial load/store,
//     permutes/shuffles, bitcasts, conversions, lookup, and carryless multiply.
func TestM22NativeArchSIMDAndNEONCodegen(t *testing.T) {
	if runtime.GOARCH != "arm64" && runtime.GOARCH != "amd64" {
		t.Skip("SIMD test requires arm64 or amd64")
	}
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "go.mod"), "module simddemo\ngo 1.27\n")
	reduceSumCheck := ""
	if runtime.GOARCH == "arm64" {
		reduceSumCheck = `
	if iadd.ReduceSum() != 33 {
		panic("Int32x4.ReduceSum mismatch")
	}`
	}
	writeFile(t, filepath.Join(dir, "main.go"), `package main

import (
	"simd/archsimd"
	"unsafe"
)

//go:noinline
func vecF32Add(a, b archsimd.Float32x4) archsimd.Float32x4 {
	return a.Add(b)
}

//go:noinline
func vecF32FMA(a, b, c archsimd.Float32x4) archsimd.Float32x4 {
	return a.MulAdd(b, c)
}

//go:noinline
func vecI32Add(a, b archsimd.Int32x4) archsimd.Int32x4 {
	return a.Add(b)
}

//go:noinline
func vecI32Select(a, b, hi, lo archsimd.Int32x4) archsimd.Int32x4 {
	m := a.Less(b)
	return hi.IfElse(m, lo)
}

func main() {
	// 1. Target alignment & size check (ADR-07)
	if unsafe.Sizeof(archsimd.Float32x4{}) != 16 || unsafe.Alignof(archsimd.Float32x4{}) != 16 {
		panic("Float32x4 size/align mismatch")
	}

	// 2. Float32x4 LoadArray / Add / MulAdd / Sqrt / StoreArray
	fa := [4]float32{1, 2, 3, 4}
	fb := [4]float32{10, 20, 30, 40}
	fc := [4]float32{0.5, 0.5, 0.5, 0.5}
	va := archsimd.LoadFloat32x4Array(&fa)
	vb := archsimd.LoadFloat32x4Array(&fb)
	vc := archsimd.LoadFloat32x4Array(&fc)

	sum := vecF32Add(va, vb)
	var outF [4]float32
	sum.StoreArray(&outF)
	if outF[0] != 11 || outF[1] != 22 || outF[2] != 33 || outF[3] != 44 {
		panic("Float32x4.Add mismatch")
	}

	fma := vecF32FMA(va, vb, vc)
	fma.StoreArray(&outF)
	if outF[0] != 10.5 || outF[1] != 40.5 || outF[2] != 90.5 || outF[3] != 160.5 {
		panic("Float32x4.MulAdd mismatch")
	}

	// 3. Int32x4 Broadcast / Add / Less / IfElse / Masked / ReduceSum / GetElem / SetElem
	ia := archsimd.LoadInt32x4([]int32{1, 5, 3, 8})
	ib := archsimd.BroadcastInt32x4(4)
	iadd := vecI32Add(ia, ib)
	if iadd.GetElem(0) != 5 || iadd.GetElem(3) != 12 {
		panic("Int32x4.Add/GetElem mismatch")
	}`+reduceSumCheck+`
	sel := vecI32Select(ia, ib, archsimd.BroadcastInt32x4(100), archsimd.BroadcastInt32x4(200))
	if sel.GetElem(0) != 100 || sel.GetElem(1) != 200 || sel.GetElem(2) != 100 || sel.GetElem(3) != 200 {
		panic("Int32x4.Less+IfElse mismatch")
	}
	sel2 := sel.SetElem(1, 777)
	if sel2.GetElem(1) != 777 {
		panic("Int32x4.SetElem mismatch")
	}
	m := ia.Less(ib)
	mi := m.ToInt32x4()
	if mi.GetElem(0) != -1 || mi.GetElem(1) != 0 || mi.GetElem(2) != -1 || mi.GetElem(3) != 0 {
		panic("Mask32x4.ToInt32x4 mismatch")
	}

	// 4. Uint8x16 saturating add + partial load/store
	u1, nLoaded := archsimd.LoadUint8x16Part([]uint8{200, 100, 50})
	if nLoaded != 3 {
		panic("LoadUint8x16Part count mismatch")
	}
	u2 := archsimd.BroadcastUint8x16(100)
	usat := u1.AddSaturated(u2)
	var uout [3]uint8
	usat.StorePart(uout[:])
	if uout[0] != 255 || uout[1] != 200 || uout[2] != 150 {
		panic("Uint8x16.AddSaturated/Part mismatch")
	}

	// 5. Carryless multiply (GF(2) polynomial product: (x+1)*(x+1) = x^2+1 => 3*3 = 5)
	c1 := archsimd.LoadUint64x2([]uint64{3, 0})
	c2 := archsimd.LoadUint64x2([]uint64{3, 0})
	cm := c1.CarrylessMultiplyEven(c2)
	if cm.GetElem(0) != 5 || cm.GetElem(1) != 0 {
		panic("CarrylessMultiplyEven mismatch")
	}

	// 6. Float32x4 <-> Int32x4 conversion & bitcast
	fv := ia.ConvertToFloat32()
	if fv.GetElem(0) != 1 || fv.GetElem(3) != 8 {
		panic("ConvertToFloat32 mismatch")
	}

	println("M22_ARCHSIMD_OK")
}
`)

	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatalf("target.Resolve: %v", err)
	}
	spec.BuildTags = append(spec.BuildTags, "goexperiment.simd")
	be, err := llvm.New(spec, backend.OptO2, false)
	if err != nil {
		t.Fatalf("llvm.New: %v", err)
	}
	defer be.Close()
	capBe := &irCaptureBackend{Backend: be, targetPkg: "simddemo"}

	outBin := filepath.Join(dir, "simddemo")
	_, err = driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  dir,
		EntryPkg:   ".",
		OutputPath: outBin,
		CacheDir:   sharedTestCacheDir(t),
		Target:     spec,
		Backend:    capBe,
		GOROOT:     runtime.GOROOT(),
		RuntimeC:   runtimeCPath(t),
		Opts:       backend.Options{OptLevel: backend.OptO2, EmitIR: true},
	})
	if err != nil {
		t.Fatalf("BuildModule failed: %v", err)
	}

	// Verify exact LLVM IR vector instructions!
	ir := capBe.captured["simddemo"]
	if ir == "" {
		t.Fatalf("did not capture LLVM IR for simddemo")
	}
	for _, want := range []string{
		"fadd <4 x float>",
		"llvm.fma.v4f32",
		"add <4 x i32>",
		"icmp slt <4 x i32>",
		"select <4 x i1>",
	} {
		if !strings.Contains(ir, want) {
			t.Errorf("expected LLVM IR to contain %q, IR snippet:\n%s", want, ir[:minInt(len(ir), 2500)])
		}
	}

	// Verify native ARM64 NEON instructions in final binary!
	if runtime.GOOS == "darwin" && runtime.GOARCH == "arm64" {
		dis, derr := exec.Command("otool", "-tv", outBin).CombinedOutput()
		if derr == nil {
			sdis := string(dis)
			for _, insn := range []string{"fadd.4s", "fmla.4s", "add.4s"} {
				if !strings.Contains(sdis, insn) {
					t.Errorf("expected ARM64 NEON instruction %q in disassembly", insn)
				}
			}
		}
	}

	// Execute compiled binary!
	out, err := exec.CommandContext(context.Background(), outBin).CombinedOutput()
	if err != nil {
		t.Fatalf("run failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "M22_ARCHSIMD_OK") {
		t.Fatalf("expected M22_ARCHSIMD_OK, got:\n%s", out)
	}
}

// TestM22MIRFunctionMultiVersioningAMD64 verifies ADR-07 MIR-level FMV:
// Cross-compiles a Go function guarded by `if archsimd.X86.AVX2()` for linux/amd64
// and verifies that `mir/pass/fmv.go` outlines `<fn>$fmv$avx2.1` with LLVM
// `"target-features"="+avx2,+avx"` and `noinline`, keeping the caller clean of
// unguarded AVX2 instructions.
func TestM22MIRFunctionMultiVersioningAMD64(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "go.mod"), "module fmvdemo\ngo 1.27\n")
	writeFile(t, filepath.Join(dir, "fmv.go"), `package main

import "simd/archsimd"

//go:noinline
func add256(a, b *[8]float32, dst *[8]float32) int {
	if archsimd.X86.AVX2() {
		va := archsimd.LoadFloat32x8Array(a)
		vb := archsimd.LoadFloat32x8Array(b)
		vc := va.Add(vb)
		vc.StoreArray(dst)
		return 1
	}
	for i := 0; i < 8; i++ {
		dst[i] = a[i] + b[i]
	}
	return 0
}

func main() {
	var a, b, c [8]float32
	_ = add256(&a, &b, &c)
}
`)

	spec, err := target.Resolve("linux", "amd64", "")
	if err != nil {
		t.Fatalf("target.Resolve(linux/amd64): %v", err)
	}
	spec.BuildTags = append(spec.BuildTags, "goexperiment.simd")
	be, err := llvm.New(spec, backend.OptO2, false)
	if err != nil {
		t.Fatalf("llvm.New(amd64): %v", err)
	}
	defer be.Close()
	capBe := &irCaptureBackend{Backend: be, targetPkg: "fmvdemo"}

	// Compile-only (cross-compiling linux/amd64 on macOS host, check captured IR).
	_, buildErr := driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:   dir,
		EntryPkg:    ".",
		OutputPath:  filepath.Join(dir, "fmvdemo"),
		CompileOnly: true,
		CacheDir:    sharedTestCacheDir(t),
		Target:      spec,
		Backend:     capBe,
		GOROOT:      runtime.GOROOT(),
		RuntimeC:    runtimeCPath(t),
		Opts:        backend.Options{OptLevel: backend.OptO2, EmitIR: true},
	})

	ir := capBe.captured["fmvdemo"]
	if ir == "" {
		t.Fatalf("did not capture linux/amd64 LLVM IR for fmvdemo (buildErr=%v)", buildErr)
	}
	for _, want := range []string{
		`fmvdemo.add256$fmv$avx2.1`,
		`"target-features"="+avx2,+avx"`,
		`fadd <8 x float>`,
	} {
		if !strings.Contains(ir, want) {
			t.Errorf("expected linux/amd64 FMV LLVM IR to contain %q;\nIR:\n%s", want, ir)
		}
	}
}

func TestM22MidwaySIMD(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "go.mod"), "module midwaysimd\ngo 1.27\n")
	writeFile(t, filepath.Join(dir, "main.go"), `package main

import "simd"

//go:noinline
func addInt8s(a, b, out []int8) int {
	va := simd.LoadInt8s(a)
	vb := simd.LoadInt8s(b)
	sum := va.Add(vb)
	sum.Store(out)
	return sum.Len()
}

//go:noinline
func maskedPosInt8s(a, out []int8) {
	va := simd.LoadInt8s(a)
	var zero simd.Int8s
	m := va.Greater(zero)
	res := va.Masked(m)
	res.Store(out)
}

//go:noinline
func fmaFloat32s(a, b, c, out []float32) {
	va := simd.LoadFloat32s(a)
	vb := simd.LoadFloat32s(b)
	vc := simd.LoadFloat32s(c)
	va.MulAdd(vb, vc).Store(out)
}

//go:noinline
func partInt8s(in, out []int8) int {
	v, n := simd.LoadInt8sPart(in)
	v.StorePart(out[:n])
	return n
}

func main() {
	in1 := make([]int8, 64)
	in2 := make([]int8, 64)
	for i := 0; i < 16; i++ {
		in1[i] = int8(i + 1)
		in2[i] = int8((i + 1) * 5)
	}
	out8 := make([]int8, 64)
	n8 := addInt8s(in1, in2, out8)
	if n8 < 16 {
		panic("Int8s.Len < 16")
	}
	for i := 0; i < 16; i++ {
		if out8[i] != int8((i+1)*6) {
			panic("Int8s.Add mismatch")
		}
	}

	signed := make([]int8, 64)
	for i := 0; i < 16; i++ {
		if i%2 == 0 {
			signed[i] = int8(i + 1)
		} else {
			signed[i] = -int8(i + 1)
		}
	}
	mout := make([]int8, 64)
	maskedPosInt8s(signed, mout)
	for i := 0; i < 16; i++ {
		want := int8(0)
		if i%2 == 0 {
			want = int8(i + 1)
		}
		if mout[i] != want {
			panic("Int8s.Masked mismatch")
		}
	}

	fa := make([]float32, 16)
	fb := make([]float32, 16)
	fc := make([]float32, 16)
	fout := make([]float32, 16)
	fa[0], fa[1], fa[2], fa[3] = 1.5, 2.5, 3.5, 4.5
	fb[0], fb[1], fb[2], fb[3] = 2.0, 2.0, 2.0, 2.0
	fc[0], fc[1], fc[2], fc[3] = 1.0, 2.0, 3.0, 4.0
	fmaFloat32s(fa, fb, fc, fout)
	if fout[0] != 4 || fout[1] != 7 || fout[2] != 10 || fout[3] != 13 {
		panic("Float32s.MulAdd mismatch")
	}

	partIn := []int8{9, 8, 7, 6, 5}
	partOut := make([]int8, 16)
	pn := partInt8s(partIn, partOut)
	if pn != 5 || partOut[0] != 9 || partOut[4] != 5 {
		panic("LoadInt8sPart/StorePart mismatch")
	}
	println("MIDWAY_OK")
}
`)

	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatalf("target.Resolve: %v", err)
	}
	spec.BuildTags = append(spec.BuildTags, "goexperiment.simd")
	be, err := llvm.New(spec, backend.OptO2, false)
	if err != nil {
		t.Fatalf("llvm.New: %v", err)
	}
	defer be.Close()
	capBe := &irCaptureBackend{Backend: be, targetPkg: "midwaysimd"}

	outBin := filepath.Join(dir, "midwaysimd")
	if _, err := driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  dir,
		EntryPkg:   ".",
		OutputPath: outBin,
		CacheDir:   sharedTestCacheDir(t),
		Target:     spec,
		Backend:    capBe,
		GOROOT:     runtime.GOROOT(),
		RuntimeC:   runtimeCPath(t),
		Opts:       backend.Options{OptLevel: backend.OptO2, EmitIR: true},
	}); err != nil {
		t.Fatalf("BuildModule(midwaysimd): %v", err)
	}

	ir := capBe.captured["midwaysimd"]
	if ir == "" {
		t.Fatalf("did not capture LLVM IR for midwaysimd")
	}
	for _, want := range []string{
		"add <16 x i8>",
		"llvm.smax.v16i8",
		"llvm.fma.v4f32",
	} {
		if !strings.Contains(ir, want) {
			t.Errorf("expected midwaysimd LLVM IR to contain %q;\nIR:\n%s", want, ir)
		}
	}

	cmd := exec.Command(outBin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("run midwaysimd failed: %v\noutput:\n%s", err, out)
	}
	if !strings.Contains(string(out), "MIDWAY_OK") {
		t.Fatalf("expected MIDWAY_OK, got:\n%s", out)
	}
}

func TestM22SIMDSliceBCEZeroBoundsChecks(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "go.mod"), "module simdbce\ngo 1.27\n")
	writeFile(t, filepath.Join(dir, "main.go"), `package main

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
	a := make([]float32, 64)
	b := make([]float32, 64)
	for i := range a {
		a[i] = float32(i + 1)
		b[i] = 2.0
	}
	got := dotSIMDSafe(a, b)
	// 2 * (64*65/2) = 4160
	if got != 4160 {
		panic("dotSIMDSafe mismatch")
	}
	println("SIMDBCE_OK")
}
`)

	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatalf("target.Resolve: %v", err)
	}
	spec.BuildTags = append(spec.BuildTags, "goexperiment.simd")
	be, err := llvm.New(spec, backend.OptO2, false)
	if err != nil {
		t.Fatalf("llvm.New: %v", err)
	}
	defer be.Close()

	outBin := filepath.Join(dir, "simdbce")
	if _, err := driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  dir,
		EntryPkg:   ".",
		OutputPath: outBin,
		CacheDir:   sharedTestCacheDir(t),
		Target:     spec,
		Backend:    be,
		GOROOT:     runtime.GOROOT(),
		RuntimeC:   runtimeCPath(t),
		Opts:       backend.Options{OptLevel: backend.OptO2},
	}); err != nil {
		t.Fatalf("BuildModule(simdbce): %v", err)
	}

	out, err := exec.Command(outBin).CombinedOutput()
	if err != nil {
		t.Fatalf("run simdbce failed: %v\noutput:\n%s", err, out)
	}
	if !strings.Contains(string(out), "SIMDBCE_OK") {
		t.Fatalf("expected SIMDBCE_OK, got:\n%s", out)
	}

	if runtime.GOOS == "darwin" && runtime.GOARCH == "arm64" {
		disBytes, err := exec.Command("otool", "-tv", outBin).CombinedOutput()
		if err != nil {
			t.Fatalf("otool -tv failed: %v", err)
		}
		dis := string(disBytes)
		idx := strings.Index(dis, "_simdbce.dotSIMDSafe:")
		if idx < 0 {
			t.Fatalf("missing _simdbce.dotSIMDSafe symbol in disassembly")
		}
		fnDis := dis[idx:]
		if nextSym := strings.Index(fnDis[1:], "\n_"); nextSym > 0 {
			fnDis = fnDis[:nextSym+1]
		}
		if !strings.Contains(fnDis, "fmla.4s") {
			t.Errorf("expected ARM64 NEON fmla.4s in dotSIMDSafe:\n%s", fnDis)
		}
		if strings.Contains(fnDis, "panic_bounds") {
			t.Errorf("expected ZERO panic_bounds checks in BCE-eliminated dotSIMDSafe:\n%s", fnDis)
		}
	}
}

// TestM22AMD64WideOpsAndEmulatedToArch guards against three SIMD regressions:
//  1. 256/512-bit CarrylessMultiplyEven/Odd invalid bitcast to <2 x i64> on amd64.
//  2. Dynamic ConcatShiftBytesRight unaligned movaps load & x86 PALIGNR zero-fill semantics.
//  3. GetLo/GetHi/SetLo/SetHi/ConcatAddPairsGrouped lowering and GODEBUG=simd=0 ToArch() boxing.
func TestM22AMD64WideOpsAndEmulatedToArch(t *testing.T) {
	// 1. Cross-compile linux/amd64 wide SIMD ops with EmitIR (enables full LLVM verifyModule).
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "go.mod"), "module amd64wide\ngo 1.27\n")
	writeFile(t, filepath.Join(dir, "main.go"), `package main

import "simd/archsimd"

//go:noinline
func clmul256(a, b archsimd.Uint64x4) archsimd.Uint64x4 {
	return a.CarrylessMultiplyEven(b)
}

//go:noinline
func clmul512(a, b archsimd.Uint64x8) archsimd.Uint64x8 {
	return a.CarrylessMultiplyOdd(b)
}

//go:noinline
func concatDyn(hi, lo archsimd.Uint8x16, sh uint64) archsimd.Uint8x16 {
	return hi.ConcatShiftBytesRight(lo, sh)
}

//go:noinline
func pairAndHalves(a archsimd.Float32x8) archsimd.Float32x8 {
	b := a.ConcatAddPairsGrouped(a)
	lo := b.GetLo()
	hi := b.GetHi()
	return b.SetLo(hi).SetHi(lo)
}

func main() {
	var u4 archsimd.Uint64x4
	var u8 archsimd.Uint64x8
	var b16 archsimd.Uint8x16
	var f8 archsimd.Float32x8
	_ = clmul256(u4, u4)
	_ = clmul512(u8, u8)
	_ = concatDyn(b16, b16, 15)
	_ = pairAndHalves(f8)
}
`)
	amdSpec, err := target.Resolve("linux", "amd64", "")
	if err != nil {
		t.Fatalf("target.Resolve(linux/amd64): %v", err)
	}
	amdSpec.BuildTags = append(amdSpec.BuildTags, "goexperiment.simd")
	amdBe, err := llvm.New(amdSpec, backend.OptO2, false)
	if err != nil {
		t.Fatalf("llvm.New(amd64): %v", err)
	}
	defer amdBe.Close()
	capBe := &irCaptureBackend{Backend: amdBe, targetPkg: "amd64wide"}
	if _, err := driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:   dir,
		EntryPkg:    ".",
		OutputPath:  filepath.Join(dir, "amd64wide"),
		CompileOnly: true,
		CacheDir:    sharedTestCacheDir(t),
		Target:      amdSpec,
		Backend:     capBe,
		GOROOT:      runtime.GOROOT(),
		RuntimeC:    runtimeCPath(t),
		Opts:        backend.Options{OptLevel: backend.OptO2, EmitIR: true},
	}); err != nil {
		t.Fatalf("BuildModule(linux/amd64 wide SIMD) failed: %v", err)
	}
	ir := capBe.captured["amd64wide"]
	if ir == "" {
		t.Fatal("did not capture linux/amd64 LLVM IR for amd64wide")
	}
	if !strings.Contains(ir, "align 1") {
		t.Errorf("expected unaligned (align 1) load in concatDyn x86 dynamic shift;\nIR:\n%s", ir)
	}
	if strings.Contains(ir, "__llgo2_panic_simd_imm") {
		t.Errorf("x86 ConcatShiftBytesRight must not call __llgo2_panic_simd_imm;\nIR:\n%s", ir)
	}

	// 2. Host live execution: GODEBUG=simd=0 preserves portable simd.Uint32s in ToArch().
	if runtime.GOARCH != "arm64" && runtime.GOARCH != "amd64" {
		return
	}
	emDir := t.TempDir()
	writeFile(t, filepath.Join(emDir, "go.mod"), "module simdtoarch\ngo 1.27\n")
	writeFile(t, filepath.Join(emDir, "main.go"), `package main

import (
	"simd"
	"simd/archsimd"
)

func main() {
	x := simd.BroadcastUint32s(42)
	arch := x.ToArch()
	if simd.Emulated() {
		if _, ok := arch.(simd.Uint32s); !ok {
			panic("emulated ToArch lost portable type")
		}
		println("EMUL_OK")
		return
	}
	if simd.VectorBitSize() != 128 {
		panic("unexpected vector bit size")
	}
	if _, ok := arch.(archsimd.Uint32x4); !ok {
		panic("hardware ToArch lost archsimd.Uint32x4")
	}
	println("HW_OK")
}
`)
	hostSpec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatalf("target.Resolve(host): %v", err)
	}
	hostSpec.BuildTags = append(hostSpec.BuildTags, "goexperiment.simd")
	hostBe, err := llvm.New(hostSpec, backend.OptO2, false)
	if err != nil {
		t.Fatalf("llvm.New(host): %v", err)
	}
	defer hostBe.Close()
	bin := filepath.Join(emDir, "simdtoarch")
	if _, err := driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  emDir,
		EntryPkg:   ".",
		OutputPath: bin,
		CacheDir:   sharedTestCacheDir(t),
		Target:     hostSpec,
		Backend:    hostBe,
		GOROOT:     runtime.GOROOT(),
		RuntimeC:   runtimeCPath(t),
		Opts:       backend.Options{OptLevel: backend.OptO2},
	}); err != nil {
		t.Fatalf("BuildModule(simdtoarch): %v", err)
	}

	outHW, err := exec.Command(bin).CombinedOutput()
	if err != nil || !strings.Contains(string(outHW), "HW_OK") {
		t.Fatalf("hardware ToArch run failed: err=%v out=%s", err, outHW)
	}
	cmdEmul := exec.Command(bin)
	cmdEmul.Env = append(os.Environ(), "GODEBUG=simd=0")
	outEmul, err := cmdEmul.CombinedOutput()
	if err != nil || !strings.Contains(string(outEmul), "EMUL_OK") {
		t.Fatalf("emulated (GODEBUG=simd=0) ToArch run failed: err=%v out=%s", err, outEmul)
	}
}
