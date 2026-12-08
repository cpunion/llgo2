package driver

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
