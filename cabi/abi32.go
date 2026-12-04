package cabi

// Embedded32 implements 32-bit embedded C ABI classification (ARM AAPCS32,
// RISC-V ILP32, and x86-32 cdecl).
type Embedded32 struct {
	Arch string // "arm", "riscv32", "386"
}

func (e Embedded32) ClassifyParam(t Type) ParamABI {
	if t.Kind == KindVoid || t.Size == 0 {
		return ParamABI{Kind: PassIgnore}
	}
	if t.Kind == KindInt || t.Kind == KindFloat || t.Kind == KindPtr {
		return ParamABI{Kind: PassDirect, Size: t.Size, Align: t.Align}
	}
	switch e.Arch {
	case "386":
		// x86-32 cdecl passes aggregates on stack via byval.
		return ParamABI{Kind: PassByVal, Size: t.Size, Align: t.Align}
	case "riscv32":
		// RISC-V ILP32: aggregates <= 2*XLEN (8B) coerced into 1-2 i32 regs; >8B indirect.
		if t.Size <= 8 {
			return ParamABI{Kind: PassCoerce, CoerceRegs: regs32(t.Size), Size: t.Size, Align: t.Align}
		}
		return ParamABI{Kind: PassIndirect, Size: t.Size, Align: t.Align}
	default:
		// ARM AAPCS32: HFA <= 4 floats on hard-float, or <= 16B coerced into i32 words.
		if t.Size <= 16 {
			return ParamABI{Kind: PassCoerce, CoerceRegs: regs32(t.Size), Size: t.Size, Align: t.Align}
		}
		return ParamABI{Kind: PassByVal, Size: t.Size, Align: t.Align}
	}
}

func (e Embedded32) ClassifyReturn(t Type) ReturnABI {
	if t.Kind == KindVoid || t.Size == 0 {
		return ReturnABI{Kind: RetVoid}
	}
	if t.Kind == KindInt || t.Kind == KindFloat || t.Kind == KindPtr {
		return ReturnABI{Kind: RetDirect, Size: t.Size, Align: t.Align}
	}
	switch e.Arch {
	case "386":
		// x86-32 cdecl returns aggregates via hidden sret pointer.
		return ReturnABI{Kind: RetSRet, Size: t.Size, Align: t.Align}
	case "riscv32":
		if t.Size <= 8 {
			return ReturnABI{Kind: RetCoerce, CoerceRegs: regs32(t.Size), Size: t.Size, Align: t.Align}
		}
		return ReturnABI{Kind: RetSRet, Size: t.Size, Align: t.Align}
	default:
		// ARM AAPCS32: aggregates <= 4 bytes return in r0; > 4 bytes return via sret.
		if t.Size <= 4 {
			return ReturnABI{Kind: RetCoerce, CoerceRegs: []RegKind{intChunkReg(t.Size)}, Size: t.Size, Align: t.Align}
		}
		return ReturnABI{Kind: RetSRet, Size: t.Size, Align: t.Align}
	}
}

func regs32(size int64) []RegKind {
	if size <= 4 {
		return []RegKind{intChunkReg(size)}
	}
	n := (size + 3) / 4
	out := make([]RegKind, n)
	for i := int64(0); i < n; i++ {
		rem := size - i*4
		if rem >= 4 {
			out[i] = RegI32
		} else {
			out[i] = intChunkReg(rem)
		}
	}
	return out
}
