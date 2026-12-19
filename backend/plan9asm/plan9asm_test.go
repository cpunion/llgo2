package plan9asm

import (
	"strings"
	"testing"

	"github.com/cpunion/p9ir"
	"github.com/xgo-dev/llgo2/target"
)

func TestMatchReflectxIcallRegabiAndEmitIR(t *testing.T) {
	const src = `
#define MAKE_FUNC_FN(NAME,INDEX) \
TEXT NAME(SB),(NOSPLIT|WRAPPER),$432 \
	NO_LOCAL_POINTERS \
	ADD	$48, RSP, R20 \
	CALL	·spillArgs(SB) \
	MOVD	$argframe+0(FP), R3 \
	MOVD	$INDEX, R3 \
	CALL	·i_x(SB) \
	CALL	·unspillArgs(SB) \
	RET

TEXT ·spillArgs(SB),NOSPLIT,$0-0
	RET

TEXT ·unspillArgs(SB),NOSPLIT,$0-0
	RET

MAKE_FUNC_FN(·f0,0)
MAKE_FUNC_FN(·f1,1)
`
	file, err := p9ir.Parse(p9ir.ArchARM64, src)
	if err != nil {
		t.Fatalf("p9ir.Parse failed: %v", err)
	}
	pkgPath := "github.com/goplus/reflectx/internal/icall512"
	resolve := llgo2ResolveSym(pkgPath, nil)
	indices, ok := matchReflectxIcallRegabiFile(file, resolve, pkgPath)
	if !ok {
		t.Fatalf("expected matchReflectxIcallRegabiFile to match")
	}
	if len(indices) != 2 || indices[0] != 0 || indices[1] != 1 {
		t.Fatalf("indices = %v, want [0 1]", indices)
	}

	darwinArm64, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatalf("target.Resolve: %v", err)
	}
	irArm64 := emitReflectxIcallIR(darwinArm64, pkgPath, indices)
	for _, want := range []string{
		`define void @"github.com/goplus/reflectx/internal/icall512.spillArgs"()`,
		`declare void @"github.com/goplus/reflectx/internal/icall512.i_x"(ptr, ptr, ptr, ptr, i64)`,
		`.globl \22_github.com/goplus/reflectx/internal/icall512.f0\22`,
		`.globl \22_github.com/goplus/reflectx/internal/icall512.f1\22`,
		`movz x17, #1`,
		`bl \22_github.com/goplus/reflectx/internal/icall512.i_x\22`,
	} {
		if !strings.Contains(irArm64, want) {
			t.Fatalf("arm64 IR missing %q", want)
		}
	}

	linuxAmd64, err := target.Resolve("linux", "amd64", "")
	if err != nil {
		t.Fatalf("target.Resolve amd64: %v", err)
	}
	irAmd64 := emitReflectxIcallIR(linuxAmd64, pkgPath, indices)
	if !strings.Contains(irAmd64, `.globl \22github.com/goplus/reflectx/internal/icall512.f0\22`) {
		t.Fatalf("amd64 IR missing ELF symbol")
	}
	if !strings.Contains(irAmd64, `callq \22github.com/goplus/reflectx/internal/icall512.i_x\22`) {
		t.Fatalf("amd64 IR missing callq i_x")
	}
}

func TestFixP9IRVperm2i128(t *testing.T) {
	// 1. Direct pattern test
	in := strings.Join([]string{
		`  %t1 = bitcast <32 x i8> %y0 to <4 x i64>`,
		`  %t2 = bitcast <32 x i8> %y1 to <4 x i64>`,
		`  %t3 = shufflevector <4 x i64> %t1, <4 x i64> %t2, <4 x i32> <i32 3, i32 7, i32 0, i32 4>`,
	}, "\n")
	got := fixP9IRVperm2i128(in)
	want := `<4 x i32> <i32 6, i32 7, i32 0, i32 1>`
	if !strings.Contains(got, want) {
		t.Fatalf("fixP9IRVperm2i128 direct mismatch:\ngot:\n%s\nwant substring: %s", got, want)
	}

	// 2. End-to-end p9ir.Parse + p9ir.Translate + fixP9IRVperm2i128 for sha512 VPERM2F128 forms
	const asmSrc = `
TEXT ·vpermTest(SB),$0-0
	VPERM2F128 $0x03, Y6, Y7, Y0
	VPERM2F128 $0x00, Y0, Y0, Y4
	VPERM2F128 $0x11, Y7, Y7, Y2
	RET
`
	file, err := p9ir.Parse(p9ir.ArchAMD64, asmSrc)
	if err != nil {
		t.Fatalf("p9ir.Parse: %v", err)
	}
	linuxAmd64, err := target.Resolve("linux", "amd64", "")
	if err != nil {
		t.Fatalf("target.Resolve: %v", err)
	}
	ir, err := p9ir.Translate(file, p9ir.Options{
		TargetTriple: linuxAmd64.Triple,
		Goarch:       "amd64",
		ResolveSym:   llgo2ResolveSym("pkg", nil),
		Sigs: map[string]p9ir.FuncSig{
			"pkg.vpermTest": {Name: "pkg.vpermTest", Ret: p9ir.Void},
		},
	})
	if err != nil {
		t.Fatalf("p9ir.Translate: %v", err)
	}
	fixed := fixP9IRVperm2i128(ir)
	for _, mask := range []string{
		`<4 x i32> <i32 6, i32 7, i32 0, i32 1>`,
		`<4 x i32> <i32 0, i32 1, i32 0, i32 1>`,
		`<4 x i32> <i32 2, i32 3, i32 2, i32 3>`,
	} {
		if !strings.Contains(fixed, mask) {
			t.Fatalf("fixed IR missing mask %s:\n%s", mask, fixed)
		}
	}
}

func TestOptimizeP9IRArm64NEON(t *testing.T) {
	const asmSrc = `
TEXT ·neonBytealgTest(SB),$0-0
	VADDP	V4.B16, V3.B16, V6.B16
	VADDP	V6.D2, V6.D2, V6.D2
	VUADDLV	V6.B16, V7
	RET
`
	file, err := p9ir.Parse(p9ir.ArchARM64, asmSrc)
	if err != nil {
		t.Fatalf("p9ir.Parse: %v", err)
	}
	darwinArm64, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatalf("target.Resolve: %v", err)
	}
	ir, err := p9ir.Translate(file, p9ir.Options{
		TargetTriple: darwinArm64.Triple,
		Goarch:       "arm64",
		ResolveSym:   llgo2ResolveSym("pkg", nil),
		Sigs: map[string]p9ir.FuncSig{
			"pkg.neonBytealgTest": {Name: "pkg.neonBytealgTest", Ret: p9ir.Void},
		},
	})
	if err != nil {
		t.Fatalf("p9ir.Translate: %v", err)
	}
	opt := optimizeP9IRArm64NEON(ir)
	for _, want := range []string{
		`call <16 x i8> @llvm.aarch64.neon.addp.v16i8(`,
		`call <2 x i64> @llvm.aarch64.neon.addp.v2i64(`,
		`call i32 @llvm.aarch64.neon.uaddlv.i32.v16i8(`,
		`declare <16 x i8> @llvm.aarch64.neon.addp.v16i8(<16 x i8>, <16 x i8>)`,
		`declare <2 x i64> @llvm.aarch64.neon.addp.v2i64(<2 x i64>, <2 x i64>)`,
		`declare i32 @llvm.aarch64.neon.uaddlv.i32.v16i8(<16 x i8>)`,
	} {
		if !strings.Contains(opt, want) {
			t.Fatalf("optimized IR missing %q:\n%s", want, opt)
		}
	}
	if strings.Contains(opt, "extractelement <16 x i8>") || strings.Contains(opt, "extractelement <16 x i64>") {
		t.Fatalf("optimized IR still contains scalarized NEON extractelement:\n%s", opt)
	}
}

func TestFixP9IRArm64FMaxMin(t *testing.T) {
	const asmSrc = `
TEXT ·fmaxTest(SB),$0-24
	FMOVD	x+0(FP), F0
	FMOVD	y+8(FP), F1
	FMAXD	F1, F0, F0
	FMIND	F1, F0, F0
	FMOVD	F0, ret+16(FP)
	RET
`
	file, err := p9ir.Parse(p9ir.ArchARM64, asmSrc)
	if err != nil {
		t.Fatalf("p9ir.Parse: %v", err)
	}
	darwinArm64, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatalf("target.Resolve: %v", err)
	}
	ir, err := p9ir.Translate(file, p9ir.Options{
		TargetTriple: darwinArm64.Triple,
		Goarch:       "arm64",
		ResolveSym:   llgo2ResolveSym("pkg", nil),
		Sigs: map[string]p9ir.FuncSig{
			"pkg.fmaxTest": {
				Name: "pkg.fmaxTest",
				Args: []p9ir.LLVMType{p9ir.LLVMType("double"), p9ir.LLVMType("double")},
				Ret:  p9ir.LLVMType("double"),
				Frame: p9ir.FrameLayout{
					Params: []p9ir.FrameSlot{
						{Offset: 0, Type: p9ir.LLVMType("double"), Index: 0},
						{Offset: 8, Type: p9ir.LLVMType("double"), Index: 1},
					},
					Results: []p9ir.FrameSlot{
						{Offset: 16, Type: p9ir.LLVMType("double"), Index: 0},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("p9ir.Translate: %v", err)
	}
	fixed := fixP9IRArm64FMaxMin(file, ir)
	for _, want := range []string{
		`@llvm.maximum.f64(`,
		`@llvm.minimum.f64(`,
	} {
		if !strings.Contains(fixed, want) {
			t.Fatalf("fixed IR missing %q:\n%s", want, fixed)
		}
	}
	for _, forbidden := range []string{
		`@llvm.maxnum.f64`,
		`@llvm.minnum.f64`,
	} {
		if strings.Contains(fixed, forbidden) {
			t.Fatalf("fixed IR still contains %q:\n%s", forbidden, fixed)
		}
	}
}
