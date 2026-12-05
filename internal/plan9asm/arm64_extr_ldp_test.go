package plan9asm

import (
	"strings"
	"testing"
)

func TestPreprocessUndef(t *testing.T) {
	src := `
#define MYREG R1
#undef MYREG
#define MYREG R2
TEXT ·foo(SB), 0, $0-0
	MOVD MYREG, R0
	RET
`
	out, err := preprocess(src)
	if err != nil {
		t.Fatalf("preprocess failed: %v", err)
	}
	if !strings.Contains(out, "MOVD R2, R0") {
		t.Fatalf("expected #undef + #define to yield R2, got:\n%s", out)
	}
	if strings.Contains(out, "MOVD R1, R0") {
		t.Fatalf("stale macro R1 leaked after #undef:\n%s", out)
	}
}

func TestARM64EXTRAndLDPPreInc(t *testing.T) {
	src := `
TEXT ·extrAndPair(SB), 0, $0-24
	MOVD a+0(FP), R1
	MOVD b+8(FP), R2
	MOVD p+16(FP), R3
	EXTR $8, R1, R2, R4
	EXTR $0, R1, R2, R5
	LDP.W 16(R3), (R6, R7)
	STP.W (R6, R7), 16(R3)
	LDPW.W 8(R3), (R8, R9)
	STPW.W (R8, R9), 8(R3)
	RET
`
	f, err := Parse(ArchARM64, src)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	ir, err := Translate(f, Options{
		TargetTriple: "arm64-apple-darwin",
		ResolveSym:   func(sym string) string { return "test." + strings.TrimPrefix(sym, "·") },
		Sigs: map[string]FuncSig{
			"test.extrAndPair": {
				Name: "test.extrAndPair",
				Args: []LLVMType{I64, I64, Ptr},
				Ret:  Void,
				Frame: FrameLayout{
					Params: []FrameSlot{
						{Offset: 0, Type: I64, Index: 0},
						{Offset: 8, Type: I64, Index: 1},
						{Offset: 16, Type: Ptr, Index: 2},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("Translate failed: %v", err)
	}
	// EXTR $8, Rm(R1), Rn(R2), Rd(R4) shifts R1 right by 8 and R2 left by 56.
	if !strings.Contains(ir, "lshr i64") || !strings.Contains(ir, ", 8") || !strings.Contains(ir, ", 56") {
		t.Fatalf("expected EXTR $8 to emit lshr by 8 and shl by 56:\n%s", ir)
	}
	// LDP.W / STP.W / LDPW.W / STPW.W must write back the pre-incremented base pointer to R3's slot.
	r3Stores := strings.Count(ir, ", ptr %reg_R3")
	// 1 initial MOVD p+16(FP), R3 + 4 pre-increment writebacks (.W) = >= 5 stores to %reg_R3.
	if r3Stores < 5 {
		t.Fatalf("expected >=5 stores to %%reg_R3 (1 init + 4 .W writebacks), got %d:\n%s", r3Stores, ir)
	}
}
